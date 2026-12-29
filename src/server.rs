//! The LocalAPI server: a Unix-domain-socket IPC surface the CLI talks to.
//!
//! Transport (MVP): newline-delimited JSON. One [`Request`] per line in, one [`Response`] JSON
//! object per line out, then the connection closes. This is deliberately the simplest thing that
//! works; the planned evolution is HTTP/1 over the same socket with `SO_PEERCRED` authorization
//! (read for anyone, write for root/same-UID), matching Tailscale's LocalAPI auth model.
//!
//! Concurrency: the [`Backend`] is shared behind a `Mutex` because every command either mutates
//! the lifecycle (`up`/`down`) or reads a consistent snapshot (`status`). Commands are naturally
//! serialized, which is the correct semantics for a node lifecycle. Connections themselves run on a
//! [`JoinSet`] (so in-flight handlers are drained on shutdown, not silently dropped) behind a
//! [`Semaphore`] cap (defense-in-depth against a connection flood).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::task::JoinSet;

use crate::auth::{self, Access, AuthPolicy};
use crate::ipn::alwayson;
use crate::ipn::syspolicy;
use crate::ipn::{self, Backend, PrefsTick};
use crate::localapi::{Request, Response, watch_usage_refusal};

/// Max bytes for a single newline-delimited request line. LocalAPI requests are tiny JSON, so this
/// is generous; its only job is to stop a single newline-less connection from growing the read
/// buffer without bound (OOM the daemon). A line longer than this is rejected and its connection
/// closed.
const MAX_LINE_BYTES: usize = 64 * 1024;

/// Generous cap on concurrently-handled connections. Defense-in-depth against a flood: an
/// unprivileged local user that can reach the socket should not be able to exhaust the daemon's
/// tasks/fds. The CLI opens one short-lived connection per command, so 128 is far above normal use.
const MAX_CONNECTIONS: usize = 128;

/// Connection permits reserved exclusively for trusted management callers (root or the daemon's
/// own effective uid) out of [`MAX_CONNECTIONS`], so a flood of unprivileged peers on a `0666`
/// socket cannot starve management operations (`down`, `logout`, `set`).
const RESERVED_PRIVILEGED_CONNECTIONS: usize = 16;

/// Deadline for a client to send a complete request line before an idle connection is closed and
/// its permit released. Bounds idle peers on a `0666` shared socket without affecting long-lived
/// `Watch`/`Nc` streams (which leave the request-line loop once their request line is received).
const REQUEST_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Two-tier connection permit pool: unprivileged peers draw only from `general`
/// (`MAX_CONNECTIONS - RESERVED_PRIVILEGED_CONNECTIONS`), while privileged callers (root or daemon
/// owner) draw from `general` and fall back to `privileged` when `general` is full.
struct ConnPool {
    general: Arc<Semaphore>,
    privileged: Arc<Semaphore>,
}

impl ConnPool {
    fn new(max_total: usize, reserved_privileged: usize) -> Self {
        let reserved = reserved_privileged.min(max_total);
        Self {
            general: Arc::new(Semaphore::new(max_total - reserved)),
            privileged: Arc::new(Semaphore::new(reserved)),
        }
    }

    fn try_acquire(&self, is_privileged: bool) -> Option<tokio::sync::OwnedSemaphorePermit> {
        if let Ok(permit) = Arc::clone(&self.general).try_acquire_owned() {
            return Some(permit);
        }
        if is_privileged {
            return Arc::clone(&self.privileged).try_acquire_owned().ok();
        }
        None
    }

    /// Free permits across both halves of the pool.
    #[cfg(test)]
    fn available_permits(&self) -> usize {
        self.general.available_permits() + self.privileged.available_permits()
    }
}

/// Reports whether `peer_uid` is a trusted management caller (root or the daemon's own effective
/// uid) eligible for the reserved connection permits in [`ConnPool`].
fn is_privileged_peer(peer_uid: Option<u32>) -> bool {
    peer_uid.is_some_and(|uid| uid == 0 || uid == auth::current_euid())
}

/// Separate, smaller cap on concurrent **long-lived** connections (`Watch` streams + `Nc` splices),
/// which hold their slot for the client's whole (possibly hours-long) lifetime — unlike a one-shot
/// `status`/`up`/`down` that returns immediately. Without a separate budget, a local user could open
/// [`MAX_CONNECTIONS`] read-gated `Watch` streams and starve the general pool, locking out every
/// short-lived control command (even `down`/`logout`) — a read-surface starving the write surface.
/// This sub-cap is drawn from a DISTINCT semaphore, so long-lived streams can never exhaust the pool
/// the one-shot control commands use. 32 is far above any real `--watch`/`nc` fan-out.
const MAX_STREAM_CONNECTIONS: usize = 32;

/// Stream permits within [`MAX_STREAM_CONNECTIONS`] that only root and the daemon owner may take,
/// so a peer that fills the general stream budget cannot lock them out of `watch`, `nc` or a
/// waiting `file list`. The same split as [`RESERVED_PRIVILEGED_CONNECTIONS`] in [`ConnPool`].
const RESERVED_PRIVILEGED_STREAMS: usize = 4;

/// The long-lived stream budget: [`MAX_STREAM_CONNECTIONS`] in total, with
/// [`RESERVED_PRIVILEGED_STREAMS`] of them kept for root and the daemon owner.
fn new_stream_pool() -> ConnPool {
    ConnPool::new(MAX_STREAM_CONNECTIONS, RESERVED_PRIVILEGED_STREAMS)
}

/// Deadline for a single `write_response` to a client. A `Watch` client that stops reading fills the
/// socket send buffer and would otherwise park the writing task forever, pinning a stream permit (the
/// write-side slowloris). A healthy local CLI drains promptly, so a few seconds is ample; on timeout
/// the stream treats the client as gone and releases its permit.
const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Deadline for the `nc` overlay connect (`connect_by_name`), mirroring the proxies' `HANDSHAKE_TIMEOUT`
/// so an `nc` to a black-holed tailnet address can't park a stream permit for the netstack's full
/// dead-connection window. The splice that follows is intentionally unbounded (a tunnel is long-lived).
const NC_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long to let in-flight connection handlers finish after a shutdown signal before they are
/// aborted. Bounds shutdown latency so a wedged handler can't keep the daemon from exiting.
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long the reply to a `logout` waits for the config file, which it only reads for a hint.
const CONFIG_READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Upper clamp on `Request::FileList { wait_sec }` so an arbitrary `u64` cannot overflow
/// `tokio::time::Instant` arithmetic. Go's CLI waits in 1-hour chunks (`file.go:833`).
const MAX_FILE_WAIT_SECS: u64 = 365 * 24 * 60 * 60;

/// Why a [`Request::Shutdown`] was refused — one variant per rung of Go's refusal ladder in
/// `serveShutdown` (`ipn/localapi/localapi.go`), in the order Go checks them.
///
/// Separate variants (rather than one pre-rendered string) because the ladder's ORDER is the
/// contract and a test has to be able to name which rung answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownRefusal {
    /// The caller may not write at all: not root, not the uid that owns the daemon. Go: `shutdown
    /// access denied` (403).
    AccessDenied,
    /// The caller MAY write, but no system policy authorises stopping the daemon. Go: `shutdown
    /// access denied by policy` (403), from `polc.GetBoolean(pkey.AllowTailscaledRestart, false)`.
    DeniedByPolicy,
}

impl ShutdownRefusal {
    /// Return Go's 403 text without the HTTP trailing newline. Log the operator remedy
    /// separately with [`Self::hint`].
    pub fn message(self) -> &'static str {
        match self {
            Self::AccessDenied => auth::denied_message(&Request::Shutdown),
            Self::DeniedByPolicy => "shutdown access denied by policy",
        }
    }

    /// What the operator would have to change for this refusal to stop happening — logged beside the
    /// refusal, never sent on the wire (see [`Self::message`]).
    pub fn hint(self) -> &'static str {
        match self {
            Self::AccessDenied => {
                "stopping the daemon requires root or the same user that owns the daemon"
            }
            Self::DeniedByPolicy => {
                "set AllowTailscaledRestart to true in the daemon's system policy file (see `tnet \
                 syspolicy list`) to permit it"
            }
        }
    }
}

/// Decide whether a [`Request::Shutdown`] may proceed — the port of `serveShutdown`'s refusal
/// ladder, minus the rung this transport cannot have.
///
/// Go checks, in order: the HTTP method; then write access; then the policy. The method rung has no
/// counterpart here (one JSON frame per request, no methods — see [`Request::Shutdown`]), so this
/// starts at write access.
///
/// **The order of the two remaining rungs is load-bearing.** Write access is checked FIRST so that a
/// caller which may not write is refused *without the policy ever being consulted*: it always gets
/// [`ShutdownRefusal::AccessDenied`], never the by-policy message, so the difference between the two
/// refusals cannot be used to read the administrator's policy state off a socket the caller was not
/// trusted with. And an authorised caller gets the two refusals apart, which is the other half of
/// the point: "you may not" and "nobody may" are different problems with different fixes.
///
/// Authorisation goes through [`auth::authorize`] rather than `access.can_write()` so there stays
/// exactly one authority on which verbs mutate (its match over `Request` is exhaustive, so a new
/// verb has to make the decision explicitly). The policy comes in as a callback that runs only
/// after write access is granted, so a refused caller never causes a policy read (Go reads the
/// policy only past the `PermitWrite` check, `ipn/localapi/localapi.go:1915-1923`). No lock, no
/// I/O of its own, so every rung is unit-testable without a socket, a second uid, or a policy file.
pub fn shutdown_verdict(
    access: Access,
    allowed_by_policy: impl FnOnce() -> bool,
) -> Result<(), ShutdownRefusal> {
    if auth::authorize(&Request::Shutdown, access).is_err() {
        return Err(ShutdownRefusal::AccessDenied);
    }
    if !allowed_by_policy() {
        return Err(ShutdownRefusal::DeniedByPolicy);
    }
    Ok(())
}

/// Whether the system policy authorises stopping the daemon — Go's
/// `polc.GetBoolean(pkey.AllowTailscaledRestart, false)`, default **false**.
///
/// Split from [`shutdown_verdict`] so the decision stays pure and the one process-global read has a
/// single named site.
fn shutdown_allowed_by_policy() -> bool {
    syspolicy::get_boolean(syspolicy::PKEY_ALLOW_TAILSCALED_RESTART, false)
}

/// The error [`serve`] returns when the LocalAPI `shutdown` verb — and only that verb — ended the
/// accept loop. It exists to make the daemon exit **non-zero**, which is the whole point of the verb.
///
/// Upstream never returns "stopped on request" as a success. `serveShutdown` publishes
/// `localapi.Shutdown`; the sole subscriber in `ipn/ipnserver/server.go` calls `ln.Close()`;
/// `hs.Serve(ln)` then fails on the closed listener and `Run` returns that error — and because the
/// context was NOT cancelled, `cmd/tailscaled/tailscaled.go` does not take its
/// `errors.Is(err, context.Canceled)` escape and hands the error to `log.Fatal`. Upstream tailscaled
/// therefore exits 1, its packaged unit's `Restart=on-failure` starts it again, and that is why the
/// policy key authorising the verb is spelled `AllowTailscaledRestart` and not `AllowShutdown`.
///
/// Returning `Ok(())` here instead would invert that on this fork specifically, because the units
/// `tnet install` writes restart on failure only — `Restart=on-failure` in
/// `packaging/systemd/tailnetd{,-tun}.service`, `KeepAlive = {Crashed: true, SuccessfulExit: false}`
/// in `packaging/launchd/cloud.tailscaled-rs.tailnetd.plist`. A clean exit is not a failure to either
/// of them, so a verb named for a restart would have permanently stopped the daemon.
///
/// The SIGINT/SIGTERM path is unaffected and still returns `Ok(())`: that is upstream's cancelled
/// context, the one case its `run()` deliberately maps to a nil error. So the exit status keeps
/// saying what it always said — 0 means "someone asked this process to go away", non-zero means
/// "bring me back" — and the two stops stay distinguishable to the service manager, which is the
/// only consumer that has to tell them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoppedByLocalApi;

impl std::fmt::Display for StoppedByLocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "stopped by the LocalAPI `shutdown` verb; exiting non-zero so the service manager \
             restarts the daemon (the policy key that permits this is AllowTailscaledRestart)"
        )
    }
}

impl std::error::Error for StoppedByLocalApi {}

/// Run the LocalAPI server until `shutdown` resolves, then clean up the socket.
///
/// Returns `Ok(())` when the caller-supplied `shutdown` future ended it (SIGINT/SIGTERM) and
/// [`StoppedByLocalApi`] when the LocalAPI `shutdown` verb did — the teardown is identical, only the
/// exit status differs, and it differs on purpose. See [`StoppedByLocalApi`].
pub async fn serve(
    socket_path: &Path,
    backend: Arc<Mutex<Backend>>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    serve_with_ready(socket_path, backend, shutdown, || ()).await
}

/// The same as [`serve`], and call `ready` once, when clients can connect. Go also opens the socket
/// first and then says so (`ipn/ipnserver/server.go`, `Server.Run`, which gets the open listener).
pub async fn serve_with_ready(
    socket_path: &Path,
    backend: Arc<Mutex<Backend>>,
    shutdown: impl std::future::Future<Output = ()>,
    ready: impl FnOnce(),
) -> Result<()> {
    #[cfg(unix)]
    let socket_perm = socket_permissions(platform_uses_peer_creds());
    #[cfg(not(unix))]
    let socket_perm: u32 = 0;

    if let Some(dir) = socket_path.parent() {
        // Prepare the socket's parent directory using Go's `safesocket/unixsocket.go:47-64` rules:
        // leave pre-existing directories alone (a `0700` state dir stays `0700`; a `0755` run dir
        // stays `0755`), and if we create a new directory for a `0666` peer-cred socket under a
        // restrictive umask, open it to `0755` so non-root callers can reach the socket.
        prepare_socket_dir(dir, socket_perm).await?;
    }
    // A stale socket from a prior run would make bind fail with EADDRINUSE.
    let _ = tokio::fs::remove_file(socket_path).await;

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding LocalAPI socket {}", socket_path.display()))?;
    #[cfg(unix)]
    {
        let bound_id = bound_socket_id(socket_path).await;
        // Set the socket inode mode as Go `safesocket/unixsocket.go:69,85-91` does: `0666` when
        // peer credentials authenticate callers (`SO_PEERCRED`/`LOCAL_PEERCRED`), `0600` otherwise.
        if let Err(err) = chmod_socket_inode(socket_path, socket_perm, bound_id).await {
            drop(listener);
            cleanup_bound_socket(socket_path, bound_id).await;
            return Err(err);
        }
    }
    // Before the lock below: a task that holds it must not hold back the message to systemd. A client
    // that connects now waits in the queue of the socket.
    ready();
    backend
        .lock()
        .await
        .set_localapi_socket_path(socket_path.to_path_buf());
    tracing::info!(socket = %socket_path.display(), "LocalAPI listening");

    // Build the auth policy ONCE (it captures the daemon's effective uid); reused for every peer.
    let policy = AuthPolicy::from_current_process();
    // Cap concurrent connections while reserving slots for root and the daemon owner.
    let conn_pool = ConnPool::new(MAX_CONNECTIONS, RESERVED_PRIVILEGED_CONNECTIONS);
    // A SEPARATE, smaller budget for long-lived streams (`Watch`/`Nc`) so they cannot exhaust the
    // general pool above and starve short-lived control commands. Acquired inside `handle_conn` only
    // when a connection turns into a stream.
    let stream_limit = Arc::new(new_stream_pool());
    // Track in-flight handlers so shutdown can drain them instead of dropping them mid-flight.
    let mut conns: JoinSet<()> = JoinSet::new();

    // The LocalAPI `shutdown` verb's stop signal: a handler that has passed the refusal ladder
    // notifies it AFTER acknowledging the request, and the accept loop below treats it exactly like
    // the caller-supplied `shutdown` future (SIGINT/SIGTERM). That is the whole mechanism — no
    // `process::exit`, no second teardown path: the listener is dropped, in-flight connections
    // drain, the socket is unlinked and the daemon's own shutdown runs. The ONE difference from the
    // signal path is the value `serve` finally returns, and hence the process's exit status: see
    // `StoppedByLocalApi`.
    //
    // `Notify::notify_one` (not `notify_waiters`) is what makes this race-free: it stores a permit
    // when nobody is parked yet, so a stop requested while the loop is inside `accept()` is still
    // observed by the `notified()` future the select re-polls.
    let stop_requested = Arc::new(Notify::new());
    let stop_waiter = Arc::clone(&stop_requested);
    let stop_signal = async move { stop_waiter.notified().await };

    // Which arm ended the accept loop. Not a detail: it is the exit status, and the exit status is
    // what the service manager reads to decide whether to start the daemon again — the difference
    // between a `shutdown` verb that restarts the daemon (upstream's behaviour, and the name of the
    // key that permits it) and one that stops it for good.
    let mut stopped_by_localapi = false;

    tokio::pin!(shutdown);
    tokio::pin!(stop_signal);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            // A LocalAPI caller asked the daemon to stop and was permitted to. It has already been
            // acknowledged on its own connection, so there is nothing left to do but stop accepting.
            () = &mut stop_signal => {
                tracing::info!("LocalAPI shutdown requested; stopping");
                stopped_by_localapi = true;
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        reap_finished_handlers(&mut conns);
                        // Read `peer_cred()` ONCE at accept (before `into_split`), failing closed
                        // to `None` on error. Per-request authorization re-reads `--operator` and
                        // `TS_PERMIT_CERT_UID` on every write request, matching Go
                        // `ipn/ipnserver/server.go:218-219`.
                        let peer_uid = auth::peer_uid(&stream);
                        let backend = Arc::clone(&backend);
                        // Acquire a connection permit; if the cap is exhausted, drop the connection
                        // (closing it) rather than queueing unboundedly. Held for the handler's life.
                        let Some(permit) = conn_pool.try_acquire(is_privileged_peer(peer_uid)) else {
                            tracing::warn!("LocalAPI: connection cap reached; dropping connection");
                            continue;
                        };
                        let stream_limit = Arc::clone(&stream_limit);
                        let stop_requested = Arc::clone(&stop_requested);
                        conns.spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_conn_with_auth(
                                stream,
                                ConnAuth::Policy(policy),
                                peer_uid,
                                backend,
                                stream_limit,
                                stop_requested,
                            )
                            .await
                            {
                                tracing::warn!(error = %e, "LocalAPI: connection error");
                            }
                        });
                    }
                    Err(e) => tracing::warn!(error = %e, "LocalAPI: accept failed"),
                }
            }
        }
    }

    // Drain in-flight handlers so they finish (or are deliberately, boundedly cancelled) instead of
    // being silently dropped when the runtime ends. Bounded by `DRAIN_TIMEOUT`; on timeout the
    // remaining tasks are aborted by dropping the `JoinSet`.
    match tokio::time::timeout(DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    })
    .await
    {
        Ok(()) => {}
        Err(_) => {
            tracing::warn!(
                "in-flight LocalAPI connections did not drain within {DRAIN_TIMEOUT:?}; aborting them"
            );
            conns.abort_all();
        }
    }

    let _ = tokio::fs::remove_file(socket_path).await;
    tracing::info!("LocalAPI stopped");
    // The teardown above is the same either way — only the answer to "was this a failure?" differs,
    // and only the service manager is asking.
    if stopped_by_localapi {
        return Err(StoppedByLocalApi.into());
    }
    Ok(())
}

/// Drop the handlers that have already finished, so the set tracks live connections only and does
/// not keep one entry for every connection the daemon has ever served. The connection cap bounds
/// live handlers, not finished ones; the shutdown drain still waits for whatever is live.
fn reap_finished_handlers(conns: &mut JoinSet<()>) {
    while let Some(joined) = conns.try_join_next() {
        if let Err(e) = joined
            && e.is_panic()
        {
            tracing::warn!(error = %e, "LocalAPI: connection handler panicked");
        }
    }
}

/// Reports whether `os` (`std::env::consts::OS`) authenticates LocalAPI Unix socket peers via
/// kernel peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED` / `getpeereid`).
///
/// Mirrors Go `safesocket.GOOSUsesPeerCreds` (`safesocket/safesocket.go:155-161`).
pub(crate) fn os_uses_peer_creds(os: &str) -> bool {
    matches!(os, "linux" | "macos" | "freebsd" | "solaris" | "illumos")
}

/// Reports whether the current platform uses peer credentials on the LocalAPI Unix socket.
///
/// Mirrors Go `safesocket.PlatformUsesPeerCreds` (`safesocket/safesocket.go:146-151`).
pub(crate) fn platform_uses_peer_creds() -> bool {
    os_uses_peer_creds(std::env::consts::OS)
}

/// File mode for the LocalAPI Unix socket inode (`safesocket/unixsocket.go:85-91`).
///
/// Returns `0666` on platforms with peer credentials so any local user who can traverse the socket
/// directory can connect (and receive read-only access unless [`AuthPolicy`] grants write), and
/// `0600` (owner-only) on platforms without peer credentials.
#[cfg(unix)]
fn socket_permissions(uses_peer_creds: bool) -> u32 {
    if uses_peer_creds { 0o666 } else { 0o600 }
}

/// Ensure the socket's parent directory exists with Go's reach semantics
/// (`safesocket/unixsocket.go:47-64`).
///
/// - Any directory component that already exists (or is created concurrently by another process) has
///   its permissions left untouched: a `0700` state directory holding unencrypted keys stays `0700`,
///   and a pre-created `0755` run directory (such as `/run/tailnetd`) stays `0755`.
/// - Each component this invocation actually creates is created with mode `0755`; when
///   `socket_perm == 0o666` and a restrictive umask stripped all group/other bits
///   (`mode & 0o077 == 0`), that newly created component is `chmod`ed to `0755`.
async fn prepare_socket_dir(
    dir: &Path,
    #[cfg_attr(not(unix), allow(unused_variables))] socket_perm: u32,
) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    match tokio::fs::metadata(dir).await {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("stat socket dir {}", dir.display()));
        }
    }
    #[cfg(unix)]
    create_socket_dir_unix(dir, socket_perm)?;
    #[cfg(not(unix))]
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("creating socket dir {}", dir.display()))?;
    Ok(())
}

/// Create missing components of `dir` one by one with mode `0755` (Go `os.MkdirAll(sockDir, 0755)`,
/// `safesocket/unixsocket.go:49`), tracking which components this call actually created:
/// - Newly created components that had all group/other bits stripped by a restrictive umask
///   (e.g. `0077`) are opened to `0755` when `socket_perm == 0o666` (`safesocket/unixsocket.go:57-63`).
/// - Pre-existing components — including any created concurrently by another process
///   (`ErrorKind::AlreadyExists`) — are left with their existing permissions untouched.
#[cfg(unix)]
fn create_socket_dir_unix(dir: &Path, socket_perm: u32) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use std::path::{Component, PathBuf};

    let mut current = PathBuf::new();
    for comp in dir.components() {
        current.push(comp);
        if !matches!(comp, Component::Normal(_)) {
            continue;
        }
        match std::fs::DirBuilder::new().mode(0o755).create(&current) {
            Ok(()) => open_new_socket_dir_if_restricted(&current, socket_perm),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = std::fs::metadata(&current)
                    .with_context(|| format!("stat socket dir {}", current.display()))?;
                if !meta.is_dir() {
                    anyhow::bail!(
                        "socket dir component {} exists and is not a directory",
                        current.display()
                    );
                }
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("creating socket dir {}", current.display()));
            }
        }
    }
    Ok(())
}

/// Record the `(dev, ino)` identity of the Unix socket just bound at `socket_path`, so both
/// `chmod_socket_inode` and error-path cleanup act only on the socket this invocation bound.
#[cfg(unix)]
async fn bound_socket_id(socket_path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = tokio::fs::symlink_metadata(socket_path).await.ok()?;
    if meta.file_type().is_socket() && meta.uid() == auth::current_euid() {
        Some((meta.dev(), meta.ino()))
    } else {
        None
    }
}

/// Remove `socket_path` on a post-bind setup failure, but ONLY if the pathname still refers to the
/// exact socket inode this invocation bound (never unlink a replacement pathname).
///
/// The check and the unlink go through one descriptor of the socket dir, and only in a dir that
/// other users cannot change ([`parent_dir_is_trusted`]): there nobody but root and the daemon can
/// replace the checked entry before it is unlinked. In any other dir the path is left alone; the
/// next start removes a stale socket before it binds.
#[cfg(unix)]
async fn cleanup_bound_socket(socket_path: &Path, expected_id: Option<(u64, u64)>) {
    let Some(expected) = expected_id else {
        return;
    };
    if let Err(e) = unlink_bound_socket(socket_path, expected) {
        tracing::warn!(
            socket = %socket_path.display(),
            error = %format!("{e:#}"),
            "LocalAPI: left the socket in place after a failed setup"
        );
    }
}

#[cfg(unix)]
fn unlink_bound_socket(socket_path: &Path, expected: (u64, u64)) -> Result<()> {
    use rustix::fs::AtFlags;
    use std::io::Error;

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = socket_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("socket path has no file name"))?;
    let dir_fd = open_dir_for_lookup(parent).context("opening the socket dir")?;
    let dir_st = rustix::fs::fstat(&dir_fd)
        .map_err(Error::from)
        .context("fstat the socket dir")?;
    let euid = auth::current_euid();
    if !parent_dir_is_trusted(&dir_st, euid) {
        anyhow::bail!("the socket dir is writable by other users");
    }
    let st = rustix::fs::statat(&dir_fd, file_name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(Error::from)
        .context("lstat the socket")?;
    if !stat_is_socket(&st) || st.st_uid != euid || stat_dev_ino(&st) != expected {
        anyhow::bail!("the path no longer names the socket this daemon bound");
    }
    rustix::fs::unlinkat(&dir_fd, file_name, AtFlags::empty())
        .map_err(Error::from)
        .context("unlink the socket")
}

/// Open a directory only to look names up in it (`fstat`, `*at` calls), so it needs search
/// permission and not read permission: a daemon-owned `0300` socket dir must still work, as it does
/// for Go, which binds and chmods by path. Linux uses `O_PATH`, macOS and FreeBSD `O_SEARCH`; where
/// the search-only open is refused (a kernel without `O_SEARCH`), a plain read open is tried.
#[cfg(unix)]
fn open_dir_for_lookup(dir: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    #[cfg(target_os = "linux")]
    let search = OFlags::PATH;
    // rustix has no name for this flag.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let search = OFlags::from_bits_retain(libc::O_SEARCH as _);
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    let search = OFlags::RDONLY;
    let open = |how: OFlags| {
        let flags = how | OFlags::DIRECTORY | OFlags::CLOEXEC;
        rustix::fs::open(dir, flags, Mode::empty())
    };
    match open(search) {
        Ok(fd) => Ok(fd),
        Err(e) if search == OFlags::RDONLY => Err(e.into()),
        Err(e) => open(OFlags::RDONLY).map_err(|_| e.into()),
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

#[cfg(unix)]
fn stat_is_socket(st: &rustix::fs::Stat) -> bool {
    rustix::fs::FileType::from_raw_mode(st.st_mode).is_socket()
}

/// The socket dir can be changed by users other than root and the daemon, and the chmod cannot be
/// bound to the socket inode, so a pathname chmod could hit a file swapped in after the check.
///
/// A `0666` socket is only a reach setting: peer credentials still authenticate every caller, so the
/// daemon keeps the bind-time mode, logs why, and keeps running. macOS `/var/run` (`root:daemon`,
/// `0775`) is such a dir, and Go puts its socket there (`paths/paths.go:59-60`); refusing to start
/// would be a regression. A `0600` socket has no peer credentials behind it, so it is refused.
#[cfg(unix)]
fn skip_chmod_in_untrusted_dir(parent: &Path, socket_path: &Path, socket_perm: u32) -> Result<()> {
    if socket_perm == 0o666 {
        tracing::warn!(
            socket = %socket_path.display(),
            dir = %parent.display(),
            "LocalAPI socket dir is writable by other users; leaving the socket at its bind-time mode, so non-root callers may not reach it"
        );
        return Ok(());
    }
    anyhow::bail!(
        "socket dir {} is writable by untrusted users; refusing to chmod {}",
        parent.display(),
        socket_path.display()
    )
}

/// Reports whether a parent directory cannot have our socket unlinked/replaced by an untrusted
/// user: owned by root or `current_euid()` and either not group/world-writable (`mode & 0o022 == 0`)
/// or carrying the sticky bit (`S_ISVTX`, e.g. `/tmp` at `1777`).
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn parent_dir_is_trusted(st: &rustix::fs::Stat, euid: u32) -> bool {
    let trusted_owner = st.st_uid == 0 || st.st_uid == euid;
    let mode = st.st_mode as u32;
    let no_untrusted_write = (mode & 0o022) == 0;
    let sticky = (mode & (libc::S_ISVTX as u32)) != 0;
    trusted_owner && (no_untrusted_write || sticky)
}

/// Set the bound socket's mode, as Go's `os.Chmod(path, perm)` does (`safesocket/unixsocket.go:69`),
/// applying the permission change to the verified socket inode without following symlinks.
///
/// - On Linux: opens the socket entry with `openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC)`,
///   verifies `fstat(fd)` (`S_ISSOCK`, `uid == current_euid()`, and matching `(dev, ino)` if given),
///   and applies `chmod` via `/proc/self/fd/{fd}` so the permission change is bound to that exact
///   inode. If `/proc` is unavailable (`ENOENT`), requires a trusted parent directory before
///   falling back to `fchmodat`.
/// - On macOS/FreeBSD: opens the parent directory, verifies `fstat(dirfd)` is not modifiable by
///   untrusted users and `fstatat(dirfd, name, AT_SYMLINK_NOFOLLOW)` matches the bound socket, then
///   calls `fchmodat(dirfd, name, mode, AT_SYMLINK_NOFOLLOW)`.
#[cfg(unix)]
async fn chmod_socket_inode(
    socket_path: &Path,
    socket_perm: u32,
    expected_id: Option<(u64, u64)>,
) -> Result<()> {
    use rustix::fs::{AtFlags, Mode, RawMode};
    use std::io::Error;

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = socket_path.file_name().ok_or_else(|| {
        anyhow::anyhow!("LocalAPI socket {} has no file name", socket_path.display())
    })?;
    let mode = Mode::from_raw_mode(socket_perm as RawMode);

    let dir_fd = open_dir_for_lookup(parent)
        .with_context(|| format!("opening socket dir {}", parent.display()))?;
    let euid = auth::current_euid();

    let dir_st = rustix::fs::fstat(&dir_fd)
        .map_err(Error::from)
        .with_context(|| format!("fstat socket dir {}", parent.display()))?;

    let verify_stat = |st: &rustix::fs::Stat| -> Result<()> {
        if !stat_is_socket(st) || st.st_uid != euid {
            anyhow::bail!(
                "LocalAPI socket {} is no longer the socket this daemon bound; refusing to chmod it",
                socket_path.display()
            );
        }
        if let Some(expected) = expected_id
            && stat_dev_ino(st) != expected
        {
            anyhow::bail!(
                "LocalAPI socket {} inode changed after bind; refusing to chmod it",
                socket_path.display()
            );
        }
        Ok(())
    };

    #[cfg(target_os = "linux")]
    {
        use rustix::fs::OFlags;
        use rustix::io::Errno;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::PermissionsExt as _;

        // `O_PATH | O_NOFOLLOW` opens the socket inode itself without connecting or following
        // symlinks.
        let how = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let sock_fd = match rustix::fs::openat(&dir_fd, file_name, how, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::LOOP) => anyhow::bail!(
                "LocalAPI socket {} is a symlink; refusing to chmod it",
                socket_path.display()
            ),
            Err(e) => {
                return Err(Error::from(e)).with_context(|| {
                    format!("opening LocalAPI socket inode {}", socket_path.display())
                });
            }
        };
        let st = rustix::fs::fstat(&sock_fd)
            .map_err(Error::from)
            .with_context(|| format!("fstat LocalAPI socket {}", socket_path.display()))?;
        verify_stat(&st)?;

        let proc_fd_path = format!("/proc/self/fd/{}", sock_fd.as_raw_fd());
        let perm = std::fs::Permissions::from_mode(socket_perm);
        match std::fs::set_permissions(proc_fd_path, perm) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "chmod {socket_perm:04o} LocalAPI socket {}",
                        socket_path.display()
                    )
                });
            }
        }
        // `/proc` unavailable: fall back to `fchmodat` only if the parent directory cannot be
        // modified by untrusted users.
        if !parent_dir_is_trusted(&dir_st, euid) {
            return skip_chmod_in_untrusted_dir(parent, socket_path, socket_perm);
        }
        rustix::fs::chmodat(&dir_fd, file_name, mode, AtFlags::empty())
            .map_err(Error::from)
            .with_context(|| {
                format!(
                    "chmod {socket_perm:04o} LocalAPI socket {}",
                    socket_path.display()
                )
            })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let st = rustix::fs::statat(&dir_fd, file_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(Error::from)
            .with_context(|| format!("lstat LocalAPI socket {}", socket_path.display()))?;
        verify_stat(&st)?;
        if !parent_dir_is_trusted(&dir_st, euid) {
            return skip_chmod_in_untrusted_dir(parent, socket_path, socket_perm);
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let flags = AtFlags::SYMLINK_NOFOLLOW;
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        let flags = AtFlags::empty();
        rustix::fs::chmodat(&dir_fd, file_name, mode, flags)
            .map_err(Error::from)
            .with_context(|| {
                format!(
                    "chmod {socket_perm:04o} LocalAPI socket {}",
                    socket_path.display()
                )
            })
    }
}

/// Mirrors Go `safesocket/unixsocket.go:57-63`: if a freshly-created socket directory for a `0666`
/// socket had all group/other bits stripped by a restrictive umask (e.g. `0077`), open it to `0755`
/// so non-root callers can reach the socket.
///
/// Go chmods by path. Here the mode change goes through a descriptor opened with `O_NOFOLLOW` and
/// applies only to a directory the daemon owns, so a symlink swapped in for the new component after
/// `mkdir` is never followed and its target is never widened. When that cannot be confirmed the
/// directory keeps its mode (non-root callers may then not reach the socket), with a warning.
#[cfg(unix)]
fn open_new_socket_dir_if_restricted(dir: &Path, socket_perm: u32) {
    if socket_perm != 0o666 {
        return;
    }
    if let Err(e) = widen_new_socket_dir(dir) {
        tracing::warn!(
            path = %dir.display(),
            error = %format!("{e:#}"),
            "LocalAPI: left the newly created socket dir at its mode"
        );
    }
}

#[cfg(unix)]
fn widen_new_socket_dir(dir: &Path) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Error;

    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::open(dir, how, Mode::empty())
        .map_err(Error::from)
        .context("opening the new socket dir")?;
    let st = rustix::fs::fstat(&fd)
        .map_err(Error::from)
        .context("fstat the new socket dir")?;
    if st.st_uid != auth::current_euid() {
        anyhow::bail!("the new socket dir is not owned by the daemon");
    }
    if Mode::from_raw_mode(st.st_mode).intersects(Mode::RWXG | Mode::RWXO) {
        return Ok(());
    }
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755))
        .map_err(Error::from)
        .context("chmod 0755 the new socket dir")
}

/// How a connection resolves its [`Access`] on each write request.
#[derive(Clone, Copy)]
enum ConnAuth {
    /// Fixed access tier, used by unit tests driving `handle_conn` directly.
    #[cfg(test)]
    Fixed(Access),
    /// Live policy: re-reads the active profile's `--operator` pref and `TS_PERMIT_CERT_UID`
    /// per request, matching Go `ipn/ipnserver/server.go:218-219`.
    Policy(AuthPolicy),
}

/// Run a blocking OS account lookup (`getpwnam_r`, `getgrouplist`) on a detached OS thread rather
/// than Tokio's blocking pool.
///
/// Tokio's runtime drop waits for every started `spawn_blocking` job to finish, so a stalled
/// account service on the blocking pool would prevent daemon exit after `serve` drains and tears
/// down the backend (even though `handle_conn` was aborted). Spawning a detached thread with a
/// oneshot reply keeps async workers free, isolates shutdown from stalled OS lookups, and fails
/// closed (`fallback`) if spawning fails or the lookup panics.
async fn run_detached_account_lookup<T, F>(fallback: T, f: F) -> T
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("localapi-auth".into())
        .spawn(move || {
            let _ = tx.send(f());
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "LocalAPI: failed to spawn account-lookup thread; failing closed");
        return fallback;
    }
    rx.await.unwrap_or(fallback)
}

impl ConnAuth {
    async fn resolve(self, peer_uid: Option<u32>, backend: &Arc<Mutex<Backend>>) -> Access {
        match self {
            #[cfg(test)]
            ConnAuth::Fixed(access) => access,
            ConnAuth::Policy(policy) => {
                let Some(uid) = peer_uid else {
                    return Access::ReadOnly;
                };
                if policy.is_root_or_owner(uid) {
                    return Access::ReadWrite;
                }
                let operator = {
                    let be = backend.lock().await;
                    be.operator_user().map(str::to_string)
                };
                // The operator, admin-group and cert-uid lookups call blocking libc account
                // functions (`getpwnam_r`, `getgrouplist`). Run them on a detached thread so a
                // slow account service neither parks an async worker nor holds Tokio runtime drop
                // after daemon teardown. Go waits for the same lookup with no deadline
                // (`ipn/ipnlocal/local.go:8080-8093`), so this does not add one. A lookup that
                // fails to finish (spawn error or panic) fails closed.
                run_detached_account_lookup(Access::ReadOnly, move || {
                    policy.access_for_uid_live(uid, operator.as_deref())
                })
                .await
            }
        }
    }
}

impl ConnAuth {
    /// Whether this caller's write grant does not depend on the active profile: root and the
    /// daemon owner. An `--operator` grant comes from the active profile's prefs.
    fn grant_is_profile_independent(self, peer_uid: Option<u32>) -> bool {
        match self {
            #[cfg(test)]
            ConnAuth::Fixed(_) => false,
            ConnAuth::Policy(policy) => peer_uid.is_some_and(|uid| policy.is_root_or_owner(uid)),
        }
    }
}

/// Holds the backend's profile gate for one write request (see [`Backend::profile_gate`]).
/// Only kept alive for its `Drop`.
enum ProfileHold {
    /// A write whose grant may come from the active profile's `--operator`.
    Shared {
        _guard: tokio::sync::OwnedRwLockReadGuard<()>,
    },
    /// A request that changes the active profile.
    Exclusive {
        _guard: tokio::sync::OwnedRwLockWriteGuard<()>,
    },
}

/// Requests that change which profile is active.
fn changes_active_profile(req: &Request) -> bool {
    matches!(
        req,
        Request::SwitchProfile { .. }
            | Request::CreateProfile { .. }
            | Request::SwitchToEmptyProfile
            | Request::DeleteProfile { .. }
    )
}

/// Result of authorizing a write request under the profile gate.
struct ResolvedWrite {
    access: Access,
    /// True when the caller matched the active profile's `--operator` grant during the initial
    /// lookup. Carried through the `(profile, operator)` recheck so `up --reset` never starts a
    /// second account lookup while holding the shared profile gate.
    matched_operator: bool,
    hold: Option<ProfileHold>,
}

/// Resolve a write request's [`Access`] so that the grant still holds when the write runs.
///
/// Go reads the operator grant once per request and runs the handler later
/// (`ipn/ipnserver/server.go:217-218`), so a profile switch in between lets the outgoing profile's
/// operator write the incoming profile. Here a write whose grant may come from `--operator` holds
/// the profile gate shared from before the grant is read until the caller drops the hold after the
/// write, and a profile switch holds it exclusively: the switch waits for such writes, and such a
/// write that arrives during a switch is authorized against the new profile. Root and the daemon
/// owner hold nothing unless they switch profiles, so their writes never wait on the gate.
async fn resolve_under_profile_hold(
    conn_auth: ConnAuth,
    peer_uid: Option<u32>,
    backend: &Arc<Mutex<Backend>>,
    req: &Request,
) -> ResolvedWrite {
    resolve_under_profile_hold_with(
        conn_auth,
        peer_uid,
        backend,
        req,
        |policy, uid, op| async move {
            run_detached_account_lookup((Access::ReadOnly, false), move || {
                policy.resolve_uid_live(uid, op.as_deref())
            })
            .await
        },
    )
    .await
}

async fn resolve_under_profile_hold_with<F, Fut>(
    conn_auth: ConnAuth,
    peer_uid: Option<u32>,
    backend: &Arc<Mutex<Backend>>,
    req: &Request,
    mut lookup: F,
) -> ResolvedWrite
where
    F: FnMut(AuthPolicy, u32, Option<String>) -> Fut,
    Fut: std::future::Future<Output = (Access, bool)>,
{
    let switches = changes_active_profile(req);
    if conn_auth.grant_is_profile_independent(peer_uid) {
        let access = conn_auth.resolve(peer_uid, backend).await;
        if !switches {
            // Root and the daemon owner hold no profile gate here, so the operator match that
            // `up --reset` needs (Go `applyImplicitPrefs`, `cmd/tailscale/cli/up.go:1162-1163`)
            // can be looked up without blocking a profile switch.
            let matched_operator = match peer_uid {
                Some(uid)
                    if matches!(
                        req,
                        Request::Up {
                            reset: true,
                            operator: None,
                            ..
                        }
                    ) =>
                {
                    let op = backend.lock().await.operator_user().map(str::to_string);
                    match op {
                        Some(op) => {
                            run_detached_account_lookup(None, move || {
                                auth::operator_uid_from_name(&op)
                            })
                            .await
                                == Some(uid)
                        }
                        None => false,
                    }
                }
                _ => false,
            };
            return ResolvedWrite {
                access,
                matched_operator,
                hold: None,
            };
        }
        // Taken with the backend lock released (the temporary guard ends with this statement).
        let gate = backend.lock().await.profile_gate();
        let hold = ProfileHold::Exclusive {
            _guard: gate.write_owned().await,
        };
        return ResolvedWrite {
            access,
            matched_operator: false,
            hold: Some(hold),
        };
    }
    loop {
        let (gate, profile_before, operator_before) = {
            let be = backend.lock().await;
            (
                be.profile_gate(),
                be.current_profile_id().to_string(),
                be.operator_user().map(str::to_string),
            )
        };
        // Resolve the grant BEFORE acquiring `profile_gate`, so a stalled account lookup
        // (`getpwnam_r` / `getgrouplist`) never holds the gate and cannot block root's
        // profile switches.
        let (access, matched_operator) = match conn_auth {
            #[cfg(test)]
            ConnAuth::Fixed(a) => (a, false),
            ConnAuth::Policy(policy) => match peer_uid {
                None => (Access::ReadOnly, false),
                Some(uid) if policy.is_root_or_owner(uid) => (Access::ReadWrite, false),
                Some(uid) => lookup(policy, uid, operator_before.clone()).await,
            },
        };
        if auth::authorize(req, access).is_err() {
            return ResolvedWrite {
                access,
                matched_operator: false,
                hold: None,
            };
        }
        let hold = if switches {
            ProfileHold::Exclusive {
                _guard: gate.write_owned().await,
            }
        } else {
            ProfileHold::Shared {
                _guard: gate.read_owned().await,
            }
        };
        // Verify the active profile and operator did not change while the lookup ran without
        // the gate. If they did, release the gate and re-resolve against the new state.
        let unchanged = {
            let be = backend.lock().await;
            be.current_profile_id() == profile_before
                && be.operator_user() == operator_before.as_deref()
        };
        if unchanged {
            return ResolvedWrite {
                access,
                matched_operator,
                hold: Some(hold),
            };
        }
        drop(hold);
    }
}

/// Why a profile-scoped stream request was refused before it started.
enum StreamRefusal {
    /// The caller lacks write permission.
    Denied,
    /// The stream budget is exhausted.
    AtCap,
}

/// Authorize a profile-scoped stream request (`nc`, a waiting `file_list`) and take what it acts
/// on from the backend, both under one profile hold (see [`resolve_under_profile_hold`]).
///
/// The grant may come from the active profile's `--operator`, and the device the request acts on
/// belongs to the active profile too. Reading both under the hold keeps a profile switch from
/// landing between them, which would hand the outgoing profile's operator the incoming profile's
/// device. The hold ends here, before the stream runs: what `take` returns stays on the device
/// the grant was checked against, and a later switch stops that device (a parked wait then answers
/// an empty list and the client asks again), so a long stream never blocks a switch. Nothing is
/// written to the client while the hold is kept.
async fn grant_stream<T>(
    conn_auth: ConnAuth,
    peer_uid: Option<u32>,
    backend: &Arc<Mutex<Backend>>,
    req: &Request,
    stream_limit: &Arc<ConnPool>,
    take: impl AsyncFnOnce(&Arc<Mutex<Backend>>) -> T,
) -> std::result::Result<(tokio::sync::OwnedSemaphorePermit, T), StreamRefusal> {
    let resolved = resolve_under_profile_hold(conn_auth, peer_uid, backend, req).await;
    if auth::authorize(req, resolved.access).is_err() {
        return Err(StreamRefusal::Denied);
    }
    // After the auth check, so a denied request never consumes a permit.
    let permit = stream_limit
        .try_acquire(is_privileged_peer(peer_uid))
        .ok_or(StreamRefusal::AtCap)?;
    let taken = take(backend).await;
    drop(resolved.hold);
    Ok((permit, taken))
}

#[cfg(test)]
async fn handle_conn(
    stream: UnixStream,
    access: Access,
    peer_uid: Option<u32>,
    backend: Arc<Mutex<Backend>>,
    stream_limit: Arc<ConnPool>,
    stop_requested: Arc<Notify>,
) -> Result<()> {
    handle_conn_with_timeout(
        stream,
        access,
        peer_uid,
        backend,
        stream_limit,
        stop_requested,
        REQUEST_READ_TIMEOUT,
    )
    .await
}

#[cfg(test)]
async fn handle_conn_with_timeout(
    stream: UnixStream,
    access: Access,
    peer_uid: Option<u32>,
    backend: Arc<Mutex<Backend>>,
    stream_limit: Arc<ConnPool>,
    stop_requested: Arc<Notify>,
    read_timeout: std::time::Duration,
) -> Result<()> {
    handle_conn_with_auth_and_timeout(
        stream,
        ConnAuth::Fixed(access),
        peer_uid,
        backend,
        stream_limit,
        stop_requested,
        read_timeout,
    )
    .await
}

async fn handle_conn_with_auth(
    stream: UnixStream,
    conn_auth: ConnAuth,
    peer_uid: Option<u32>,
    backend: Arc<Mutex<Backend>>,
    stream_limit: Arc<ConnPool>,
    stop_requested: Arc<Notify>,
) -> Result<()> {
    handle_conn_with_auth_and_timeout(
        stream,
        conn_auth,
        peer_uid,
        backend,
        stream_limit,
        stop_requested,
        REQUEST_READ_TIMEOUT,
    )
    .await
}

async fn handle_conn_with_auth_and_timeout(
    stream: UnixStream,
    conn_auth: ConnAuth,
    peer_uid: Option<u32>,
    backend: Arc<Mutex<Backend>>,
    stream_limit: Arc<ConnPool>,
    stop_requested: Arc<Notify>,
    read_timeout: std::time::Duration,
) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = Vec::new();

    loop {
        let read_result = match tokio::time::timeout(
            read_timeout,
            read_capped_line(&mut reader, &mut line),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                tracing::debug!(
                    peer_uid = ?peer_uid,
                    "LocalAPI: idle connection timed out waiting for request line"
                );
                break;
            }
        };
        match read_result {
            LineResult::Eof => break,
            LineResult::TooLong => {
                // A line exceeded the cap: refuse it and close the connection (the framing is now
                // out of sync — we'd be mid-line). One response, then we're done with this peer.
                let response = Response::Error {
                    message: "request too large".into(),
                };
                write_response(&mut write_half, &response).await?;
                break;
            }
            LineResult::Line => {
                // Decode strictly: an invalid-UTF-8 line is rejected cleanly (not lossily patched
                // with U+FFFD and fed to the JSON parser). Like the malformed-JSON path below, we
                // answer with an error and keep handling subsequent lines, never closing the loop.
                let text = match std::str::from_utf8(&line) {
                    Ok(t) => t,
                    Err(_) => {
                        let response = Response::Error {
                            message: "bad request: invalid UTF-8".into(),
                        };
                        write_response(&mut write_half, &response).await?;
                        continue;
                    }
                };
                if text.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<Request>(text) {
                    // `Watch` is terminal for this connection: it takes over the socket and streams
                    // until the client disconnects (or shutdown). It is read-only, so it is gated
                    // exactly like `Status` — anyone who may read may watch.
                    //
                    // DUAL-PATH dispatch (the mask is the selector): a BARE watch (no mask fields)
                    // streams `Response::Status` via the UNCHANGED `stream_watch` (byte-for-byte
                    // back-compat for `tnet status --watch`); a MASKED watch (any field set) streams
                    // `Response::Notify` via `stream_notify`, built on the engine's IPN bus. Both take
                    // a stream permit first, so the permit accounting is identical on either path.
                    Ok(Request::Watch {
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
                    }) => {
                        // Judge the SUBSCRIPTION before subscribing it to anything: Go's
                        // `serveWatchIPNBus` runs all of its refusals ahead of `WatchNotifications`,
                        // so a refused watcher never takes a resource and never emits a frame. A
                        // refusal is a request-level error like a denied `nc` — write the error line
                        // and keep the request loop alive, because this connection was never
                        // hijacked.
                        if let Some(message) = watch_usage_refusal(&Request::Watch {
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
                        }) {
                            write_response(&mut write_half, &Response::Error { message }).await?;
                            continue;
                        }
                        // A long-lived stream: take a permit from the SEPARATE stream budget so a
                        // flood of `Watch` connections can't starve the short-lived control pool. If
                        // the stream budget is exhausted, refuse cleanly (the client can retry) rather
                        // than holding the connection — a `Watch` is best-effort observability.
                        let Some(_stream_permit) =
                            stream_limit.try_acquire(is_privileged_peer(peer_uid))
                        else {
                            tracing::warn!("LocalAPI: stream cap reached; refusing watch");
                            write_response(
                                &mut write_half,
                                &Response::Error {
                                    message: "too many concurrent watch/nc streams; try again"
                                        .into(),
                                },
                            )
                            .await?;
                            break;
                        };
                        // A masked watch gets its identity here, before anything is streamed: the
                        // session id is registered with the backend before the client can read it,
                        // so a foreground serve keyed on it is accepted, and this connection owns
                        // removing that serve however the watch ends (Go
                        // `ipn/ipnlocal/local.go:4057`, `defer b.DeleteForegroundSession`).
                        let masked = initial_state
                            || initial_netmap
                            || prefs
                            || policy
                            || suggested_exit_node
                            || initial_status
                            || peer_changes
                            || peer_patches
                            || suspend_when_behind
                            || engine_updates
                            || initial_drive_shares
                            || initial_outgoing_files
                            || initial_health
                            || health_actions
                            || initial_client_version
                            || peer_wireguard_state;
                        let session = if masked {
                            match NotifySession::new(initial_state) {
                                Ok(session) => Some(session),
                                Err(e) => {
                                    let _ = write_response(
                                        &mut write_half,
                                        &Response::Error {
                                            message: e.to_string(),
                                        },
                                    )
                                    .await;
                                    break;
                                }
                            }
                        } else {
                            None
                        };
                        let (registration, resume_notify) =
                            match session.as_ref().and_then(NotifySession::pending_id) {
                                Some(id) => {
                                    let (ended, resume) = {
                                        let mut be = backend.lock().await;
                                        let ended = be.register_watch_session(id.clone());
                                        let resume = be.register_watch_resume(id.clone());
                                        (ended, resume)
                                    };
                                    // Dropping the sender also starts cleanup on handler cancellation
                                    // (including JoinSet::abort_all). Run it independently so cancellation
                                    // cannot interrupt it while it waits for the backend lock or re-arms.
                                    let (done, closed) = tokio::sync::oneshot::channel::<()>();
                                    let backend = Arc::clone(&backend);
                                    let cleanup = tokio::spawn(async move {
                                        let _ = closed.await;
                                        backend.lock().await.end_watch_session(&id).await;
                                    });
                                    (Some((ended, done, cleanup)), Some(resume))
                                }
                                None => (None, None),
                            };
                        // Watch takes over this connection. A quiet backend may never write
                        // again after the snapshot, so wait for client EOF alongside either
                        // stream. Dropping the losing future also drops its subscriptions.
                        let watch = async {
                            match session {
                                None => stream_watch(&mut write_half, &backend).await,
                                Some(session) => {
                                    stream_notify(
                                        &mut write_half,
                                        &backend,
                                        session,
                                        initial_state,
                                        initial_netmap,
                                        prefs,
                                        policy,
                                        suggested_exit_node,
                                        initial_status,
                                        peer_changes,
                                        peer_patches,
                                        suspend_when_behind,
                                        initial_health,
                                        health_actions,
                                        initial_outgoing_files,
                                        EngineFeeds {
                                            engine_updates,
                                            initial_client_version,
                                            peer_wireguard_state,
                                        },
                                        resume_notify,
                                    )
                                    .await
                                }
                            }
                        };
                        // A write that drops this session's foreground serve ends the watch, so
                        // the foreground client sees its serve is gone (Go `serve.go:410-425`).
                        let ended_by_write = async {
                            match &registration {
                                Some((end, _, _)) => end.notified().await,
                                None => std::future::pending().await,
                            }
                        };
                        let mut sink = tokio::io::sink();
                        let outcome = tokio::select! {
                            result = watch => result,
                            _ = tokio::io::copy(&mut reader, &mut sink) => Ok(()),
                            () = ended_by_write => Ok(()),
                        };
                        // Every way out of the select above, the client hanging up included,
                        // comes through here: the session's foreground serve goes with it.
                        if let Some((_, done, cleanup)) = registration {
                            drop(done);
                            cleanup.await.context("cleaning up foreground watch")?;
                        }
                        outcome?;
                        break;
                    }
                    // `nc` is terminal for this connection like `Watch`, but it is a WRITE (it opens
                    // an outbound connection), so it is authorized here before connecting. On a
                    // successful connect the daemon acks, then splices the LocalAPI socket <-> the
                    // overlay TCP stream bidirectionally (taking over `reader` + `write_half`). On a
                    // denied/failed connect it writes a normal error line and keeps the request loop
                    // alive (the connection was never hijacked).
                    Ok(req @ Request::Nc { .. }) => {
                        // The grant and the device are read under one profile hold, so the
                        // connect runs on the device of the profile the grant came from.
                        let granted = grant_stream(
                            conn_auth,
                            peer_uid,
                            &backend,
                            &req,
                            &stream_limit,
                            async |b| b.lock().await.device_handle(),
                        )
                        .await;
                        let (_stream_permit, dev) = match granted {
                            Ok(granted) => granted,
                            Err(StreamRefusal::Denied) => {
                                tracing::warn!(peer_uid = ?peer_uid, "denied LocalAPI nc: caller lacks write permission");
                                write_response(
                                    &mut write_half,
                                    &Response::Error {
                                        message: auth::denied_message(&req).into(),
                                    },
                                )
                                .await?;
                                continue;
                            }
                            // A long-lived splice runs on the SEPARATE stream budget. If it is
                            // exhausted, refuse: the connection was never hijacked, so keep the
                            // request loop alive.
                            Err(StreamRefusal::AtCap) => {
                                tracing::warn!("LocalAPI: stream cap reached; refusing nc");
                                write_response(
                                    &mut write_half,
                                    &Response::Error {
                                        message: "too many concurrent watch/nc streams; try again"
                                            .into(),
                                    },
                                )
                                .await?;
                                continue;
                            }
                        };
                        let Request::Nc { host, port } = req else {
                            unreachable!("matched as nc above");
                        };
                        // `stream_nc` returns Ok(true) if it hijacked the connection (spliced to EOF),
                        // Ok(false) if it only wrote an error line (connect failed) and the loop
                        // should continue serving this peer.
                        if stream_nc(&mut reader, &mut write_half, dev, &host, port).await? {
                            break;
                        }
                    }
                    // `debug capture -o` takes over the connection like `nc`: one ack line, then raw
                    // pcap bytes. `debug capture PATH` answers with one line when it ends, and ends
                    // when the client leaves. Both are WRITEs (they tap all plaintext traffic), so
                    // they are authorized here, and a refusal keeps the request loop alive.
                    Ok(req @ (Request::DebugCaptureStream | Request::DebugCapture { .. })) => {
                        // The grant and the device are read under one profile hold, as for `nc`.
                        let granted = grant_stream(
                            conn_auth,
                            peer_uid,
                            &backend,
                            &req,
                            &stream_limit,
                            async |b| b.lock().await.device_handle(),
                        )
                        .await;
                        let refused = |message: &str| Response::Error {
                            message: message.into(),
                        };
                        let response = match granted {
                            Ok((_stream_permit, dev)) => match (&req, dev) {
                                (Request::DebugCapture { path, seconds }, dev) => {
                                    match capture_to_path(
                                        path,
                                        *seconds,
                                        peer_uid,
                                        dev,
                                        &mut reader,
                                    )
                                    .await
                                    {
                                        Some(response) => response,
                                        None => break, // the client hung up
                                    }
                                }
                                (_, Some(dev)) => {
                                    // Audit the GRANT of a sensitive op (a dataplane packet tap).
                                    tracing::info!(peer_uid = ?peer_uid, "debug capture stream started");
                                    if stream_debug_capture(&mut reader, &mut write_half, dev)
                                        .await?
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                (_, None) => refused("node is not up"),
                            },
                            Err(StreamRefusal::Denied) => {
                                tracing::warn!(peer_uid = ?peer_uid, "denied LocalAPI debug capture: caller lacks write permission");
                                refused(auth::denied_message(&req))
                            }
                            Err(StreamRefusal::AtCap) => {
                                tracing::warn!(
                                    "LocalAPI: stream cap reached; refusing debug capture"
                                );
                                refused("too many concurrent watch/nc streams; try again")
                            }
                        };
                        write_response(&mut write_half, &response).await?;
                    }
                    // `debug portmap` is terminal for this connection like `Watch`: it takes over
                    // the socket and streams one log line per frame until the run ends. It is a
                    // WRITE (it asks the LAN gateway to forward traffic inward), so it is authorized
                    // here before anything is sent, exactly like `nc`.
                    Ok(req @ Request::DebugPortmap { .. }) => {
                        let access = conn_auth.resolve(peer_uid, &backend).await;
                        if auth::authorize(&req, access).is_err() {
                            tracing::warn!(peer_uid = ?peer_uid, "denied LocalAPI debug portmap: caller lacks write permission");
                            write_response(
                                &mut write_half,
                                &Response::Error {
                                    message: auth::denied_message(&req).into(),
                                },
                            )
                            .await?;
                            continue;
                        }
                        // A long-lived stream (up to the requested duration): take a permit from the
                        // SEPARATE stream budget, after the auth check so a denied run never consumes
                        // one. If exhausted, refuse cleanly and keep serving this peer.
                        let Some(_stream_permit) =
                            stream_limit.try_acquire(is_privileged_peer(peer_uid))
                        else {
                            tracing::warn!("LocalAPI: stream cap reached; refusing debug portmap");
                            write_response(
                                &mut write_half,
                                &Response::Error {
                                    message: "too many concurrent watch/nc streams; try again"
                                        .into(),
                                },
                            )
                            .await?;
                            continue;
                        };
                        // Audit the GRANT of a sensitive op (asking the router to open a hole).
                        tracing::info!(peer_uid = ?peer_uid, "debug portmap started");
                        stream_debug_portmap(&mut write_half, req).await?;
                        break;
                    }
                    // `shutdown` is terminal for this connection AND for the daemon, so like `Watch`
                    // and `nc` it is handled here rather than in `dispatch`: the ORDER of "answer the
                    // caller, then stop" is the port (Go writes its 200 and FLUSHES before publishing
                    // the `localapi.Shutdown` event), and `dispatch` cannot express it — it returns a
                    // response that the caller of `dispatch` writes afterwards, which would stop the
                    // daemon while its acknowledgement was still unwritten.
                    //
                    // Both refusals keep the request loop alive (`continue`): a caller that was told
                    // "no" still has a usable connection, exactly as a refused `POST` leaves Go's
                    // HTTP connection open.
                    Ok(Request::Shutdown) => {
                        let access = conn_auth.resolve(peer_uid, &backend).await;
                        if let Err(refusal) = shutdown_verdict(access, shutdown_allowed_by_policy) {
                            // Audit every refused attempt to stop the daemon, naming which rung
                            // answered — an unauthorized caller probing the socket and a permitted
                            // caller hitting a policy that says no are different events. The
                            // remediation rides here rather than on the wire: the caller gets Go's
                            // bare phrase, the operator who can act on it gets the whole story.
                            tracing::warn!(
                                peer_uid = ?peer_uid,
                                refusal = ?refusal,
                                hint = refusal.hint(),
                                "denied LocalAPI shutdown"
                            );
                            write_response(
                                &mut write_half,
                                &Response::Error {
                                    message: refusal.message().into(),
                                },
                            )
                            .await?;
                            continue;
                        }
                        // Acknowledge FIRST, so the caller learns its request was accepted even
                        // though the daemon is about to stop answering. `write_response` flushes.
                        write_response(
                            &mut write_half,
                            &Response::Ok {
                                message: "shutdown accepted; the daemon is stopping".into(),
                            },
                        )
                        .await?;
                        // Audit the GRANT: this is the one LocalAPI verb that ends the process.
                        tracing::info!(peer_uid = ?peer_uid, "LocalAPI shutdown accepted");
                        stop_requested.notify_one();
                        break;
                    }
                    // Waiting `file_list` (`wait_sec > 0`, Go `GET /localapi/v0/files/?waitsec=N`,
                    // `feature/taildrop/localapi.go:419-435`): runs on the separate `stream_limit`
                    // budget and cancels immediately on a full hang-up (not a write-only
                    // half-close) so a Ctrl-C'd `tnet file get --wait` drops its engine waiter and
                    // releases its permit at once. `wait_sec` of `None` or `Some(0)` falls through
                    // to `dispatch` as a non-blocking read without taking a stream permit.
                    Ok(
                        req @ Request::FileList {
                            wait_sec: Some(secs),
                        },
                    ) if secs > 0 => {
                        // The grant and the wait are taken under one profile hold, so the wait
                        // runs on the device of the profile the grant came from. A later switch
                        // stops that device, which ends the wait with an empty list.
                        let granted = grant_stream(
                            conn_auth,
                            peer_uid,
                            &backend,
                            &req,
                            &stream_limit,
                            async |b| b.lock().await.spawn_taildrop_wait(),
                        )
                        .await;
                        // The wait runs as a backend-owned task (not here), so `down`, a profile
                        // switch or daemon shutdown ends it before it stops the device.
                        let (_stream_permit, wait) = match granted {
                            Ok(granted) => granted,
                            Err(StreamRefusal::Denied) => {
                                tracing::warn!(
                                    peer_uid = ?peer_uid,
                                    "denied LocalAPI file_list wait: caller lacks write permission (requires root or the same user that owns the daemon)"
                                );
                                write_response(
                                    &mut write_half,
                                    &Response::Error {
                                        message: auth::denied_message(&req).into(),
                                    },
                                )
                                .await?;
                                continue;
                            }
                            Err(StreamRefusal::AtCap) => {
                                tracing::warn!(
                                    "LocalAPI: stream cap reached; refusing file_list wait"
                                );
                                write_response(
                                    &mut write_half,
                                    &Response::Error {
                                        message: "too many concurrent watch/nc streams; try again"
                                            .into(),
                                    },
                                )
                                .await?;
                                continue;
                            }
                        };
                        let Some((rx, abort)) = wait else {
                            write_response(
                                &mut write_half,
                                &Response::Error {
                                    message: "node is not up".into(),
                                },
                            )
                            .await?;
                            continue;
                        };
                        let wait_fut = backend_taildrop_wait(rx, abort);
                        match await_file_list_response(&mut reader, wait_fut, secs).await {
                            FileWaitOutcome::Reply(response) => {
                                write_response(&mut write_half, &response).await?;
                            }
                            FileWaitOutcome::ClientDisconnected => break,
                        }
                    }
                    // `file cp` (both with and without progress): the dispatch arm's gates, then
                    // the transfer watched for client hang-up so leaving in the middle cancels the
                    // send, matching Go cancelling `serveFilePut` when the HTTP request context
                    // ends (`feature/taildrop/localapi.go:132-135`). With `progress`, the transfer
                    // also writes its byte counts on this connection before the final reply (the
                    // stand-in for Go's `OutgoingFiles` feed, `cmd/tailscale/cli/file.go:146-172`).
                    // Not terminal: the loop goes on serving this connection afterwards.
                    Ok(req) if is_cancellable_file_cp(&req) => {
                        let resolved =
                            resolve_under_profile_hold(conn_auth, peer_uid, &backend, &req).await;
                        let response = serve_file_cp(
                            req,
                            resolved.access,
                            peer_uid,
                            &backend,
                            &mut reader,
                            &mut write_half,
                        )
                        .await?;
                        drop(resolved.hold);
                        let Some(response) = response else {
                            break; // the client hung up, which cancelled the transfer
                        };
                        write_response(&mut write_half, &response).await?;
                    }
                    Ok(req) => {
                        let resolved = if auth::requires_write(&req) {
                            resolve_under_profile_hold(conn_auth, peer_uid, &backend, &req).await
                        } else {
                            // Every caller may ping, but some probes are kept for those with write
                            // access. No profile hold: a ping can wait ten seconds.
                            let access = if matches!(req, Request::Ping { .. }) {
                                conn_auth.resolve(peer_uid, &backend).await
                            } else {
                                Access::ReadOnly
                            };
                            ResolvedWrite {
                                access,
                                matched_operator: false,
                                hold: None,
                            }
                        };
                        // Boxed: in a debug build this future is so large that an `up`
                        // overflows the 2 MiB stack of a worker thread.
                        let response = Box::pin(dispatch_with_operator_match(
                            req,
                            resolved.access,
                            peer_uid,
                            resolved.matched_operator,
                            &backend,
                        ))
                        .await;
                        // The write is done: a waiting profile switch may go ahead.
                        drop(resolved.hold);
                        write_response(&mut write_half, &response).await?;
                    }
                    Err(e) => {
                        let response = Response::Error {
                            message: format!("bad request: {e}"),
                        };
                        write_response(&mut write_half, &response).await?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Whether `req` is a `file cp` transfer that `handle_conn_with_auth_and_timeout` watches for client
/// hang-up (both with and without `--progress`; `target_only` is a quick local check handled by
/// `dispatch`).
fn is_cancellable_file_cp(req: &Request) -> bool {
    matches!(
        req,
        Request::FileCp {
            target_only: false,
            ..
        }
    )
}

/// A `file cp` (with or without progress): its gates (write access, then the caller-uid rule for a
/// path the daemon opens, then a running engine), then either [`Backend::file_cp_with_progress`] or
/// [`Backend::file_cp`]. When `progress` is set, start and progress lines are written to
/// `write_half` as they come, and the final reply is returned for the caller to write after them. In
/// both forms, a client that goes away drops the transfer, which cancels it: a failed write is an
/// error, and a hang-up seen while nothing is written returns `None`. Both end the connection.
async fn serve_file_cp(
    req: Request,
    access: Access,
    peer_uid: Option<u32>,
    backend: &Arc<Mutex<Backend>>,
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
) -> Result<Option<Response>> {
    if auth::authorize(&req, access).is_err() {
        tracing::warn!(
            peer_uid = ?peer_uid,
            "denied LocalAPI write: caller lacks write permission (requires root or the same user that owns the daemon)"
        );
        return Ok(Some(Response::Error {
            message: auth::denied_message(&req).into(),
        }));
    }
    let Request::FileCp {
        path,
        peer,
        name,
        progress: want_progress,
        stable_id,
        ..
    } = req
    else {
        unreachable!("matched as file cp above");
    };
    if let Err(message) = crate::ipn::check_path_caller(peer_uid, auth::current_euid(), "file cp") {
        tracing::warn!(
            peer_uid = ?peer_uid,
            "denied LocalAPI file cp: cross-uid daemon path access"
        );
        return Ok(Some(Response::Error { message }));
    }
    let (dev, outgoing) = {
        let be = backend.lock().await;
        (be.device_handle(), be.outgoing_files())
    };
    let Some(dev) = dev else {
        return Ok(Some(Response::Error {
            message: "node is not up".into(),
        }));
    };
    if want_progress {
        let (lines, progress) = tokio::sync::mpsc::channel(4);
        let send = Backend::file_cp_with_progress(
            &dev,
            &outgoing,
            &path,
            &peer,
            stable_id.as_deref(),
            name.as_deref(),
            lines,
        );
        relay_file_cp(reader, write_half, Some(progress), send).await
    } else {
        let send = Backend::file_cp(
            &dev,
            &outgoing,
            &path,
            &peer,
            stable_id.as_deref(),
            name.as_deref(),
        );
        relay_file_cp(reader, write_half, None, send).await
    }
}

/// Write any `progress` lines until `send` ends, and return its reply. `None` means that the client
/// hung up first. A stalled transfer (or one without progress) writes nothing, so only the socket
/// state shows that.
async fn relay_file_cp(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    mut progress: Option<tokio::sync::mpsc::Receiver<Response>>,
    send: impl std::future::Future<Output = Response>,
) -> Result<Option<Response>> {
    tokio::pin!(send);
    loop {
        tokio::select! {
            biased;
            Some(line) = async {
                match progress.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => write_response(write_half, &line).await?,
            response = &mut send => {
                // Lines the transfer queued before it finished go out before its final reply.
                if let Some(rx) = progress.as_mut() {
                    while let Ok(line) = rx.try_recv() {
                        write_response(write_half, &line).await?;
                    }
                }
                return Ok(Some(response));
            }
            () = client_hung_up(reader) => return Ok(None),
        }
    }
}

/// Outcome of awaiting Taildrop files on a LocalAPI connection.
enum FileWaitOutcome {
    /// Reply to the client and keep the connection loop alive.
    Reply(Box<Response>),
    /// The client disconnected while waiting; exit the connection loop.
    ClientDisconnected,
}

/// The reply side of a [`Backend::spawn_taildrop_wait`] task. Dropping the returned future
/// (deadline, client gone) aborts the task. When the device stops first (`down`, profile switch,
/// daemon shutdown), `stop_device` ends the task and this yields an empty list, so `--wait` and
/// `--loop` re-query and see the new profile or "node is not up".
///
/// The abort guard is built here, before the future exists, so dropping a future that was never
/// polled (the client hung up before the first poll) still aborts the task.
fn backend_taildrop_wait<E>(
    rx: tokio::sync::oneshot::Receiver<std::result::Result<Vec<tailscale::WaitingFile>, E>>,
    abort: tokio::task::AbortHandle,
) -> impl std::future::Future<Output = std::result::Result<Vec<crate::localapi::WaitingFileReport>, E>>
{
    let abort = AbortOnDrop(abort);
    async move {
        let _abort = abort;
        match rx.await {
            Ok(Ok(waiting)) => Ok(waiting
                .into_iter()
                .map(|w| crate::localapi::WaitingFileReport {
                    name: w.name,
                    size: w.size,
                })
                .collect()),
            Ok(Err(e)) => Err(e),
            Err(_stopped) => Ok(Vec::new()),
        }
    }
}

/// Aborts a backend-owned task when dropped.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Race a Taildrop wait future against `wait_sec` and a full client hang-up (`client_hung_up`). A
/// stopped device ends the wait from inside `wait_fut` (see `Backend::spawn_taildrop_wait`).
///
/// Disconnect is seen without consuming buffered input: a request the client sends behind the wait
/// stays buffered for the connection loop, and a client that only half-closes its write side
/// (`SHUT_WR`) still waits for its reply until either the deadline expires or it closes the whole
/// connection.
///
/// Mirrors Go `feature/taildrop/localapi.go:419-435`:
/// - Arrival before deadline -> `Response::Files { files }`.
/// - Deadline expiry -> `Response::Files { files: [] }` (never `Response::Error`).
/// - Store/device error before deadline -> `Response::Error`.
/// - Full hang-up -> drops `wait_fut` immediately and returns `ClientDisconnected`.
async fn await_file_list_response<F, E>(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    wait_fut: F,
    wait_sec: u64,
) -> FileWaitOutcome
where
    F: std::future::Future<
            Output = std::result::Result<Vec<crate::localapi::WaitingFileReport>, E>,
        >,
    E: std::fmt::Debug,
{
    let timeout = std::time::Duration::from_secs(wait_sec.min(MAX_FILE_WAIT_SECS));
    await_file_list_response_with_timeout(reader, wait_fut, timeout).await
}

async fn await_file_list_response_with_timeout<F, E>(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    wait_fut: F,
    timeout: std::time::Duration,
) -> FileWaitOutcome
where
    F: std::future::Future<
            Output = std::result::Result<Vec<crate::localapi::WaitingFileReport>, E>,
        >,
    E: std::fmt::Debug,
{
    tokio::select! {
        timed = tokio::time::timeout(timeout, wait_fut) => {
            match timed {
                Ok(Ok(files)) => FileWaitOutcome::Reply(Box::new(Response::Files { files })),
                Ok(Err(e)) => FileWaitOutcome::Reply(Box::new(Response::Error {
                    message: format!("list taildrop files failed: {e:?}"),
                })),
                Err(_elapsed) => FileWaitOutcome::Reply(Box::new(Response::Files { files: Vec::new() })),
            }
        }
        // Client closed the socket (e.g. Ctrl-C): drop `wait_fut` immediately so the engine
        // waiter unregisters and `handle_conn` releases its `stream_limit` permit.
        () = client_hung_up(reader) => FileWaitOutcome::ClientDisconnected,
    }
}

/// Resolve when the client closes the whole connection, without consuming any buffered input.
/// A client that only half-closed its write side (`SHUT_WR`) or sent more input ahead still waits
/// for its answers; the write side tells a half-close from a full hang-up.
async fn client_hung_up(reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>) {
    use tokio::io::Interest;
    if reader.fill_buf().await.is_err() {
        return;
    }
    // A client that only stopped sending still waits for its answers. The write side tells the two
    // apart. It is ready nearly always, hence the pause.
    let both = Interest::READABLE | Interest::WRITABLE;
    while let Ok(ready) = reader.get_ref().ready(both).await {
        if ready.is_write_closed() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Stream `status` over a connection: emit an initial [`StatusReport`] line, then one more on each
/// engine connection-state transition, surviving device replacement (`down`+`up`), until the client
/// disconnects or the daemon shuts down. The analogue of `tailscale status --watch`.
///
/// ## Why it is a two-level loop (and not just `rx.changed()`)
///
/// The engine's `DeviceState` receiver is **per-device**: each `up` builds a fresh `Device` with a
/// fresh receiver. A naive single-receiver loop goes deaf the moment a `down`+`up` replaces the
/// device, and never starts at all if the watch began before the first `up`. So we also subscribe to
/// the backend's **lifecycle** channel ([`Backend::watch_lifecycle`], bumped on every `up`/`down`)
/// and re-derive the current device receiver on each lifecycle change. The outer loop owns one
/// "device epoch"; the inner loop streams that epoch's transitions until the device goes away or a
/// lifecycle change supersedes it.
///
/// ## The load-bearing rule: snapshot FIRST, then await
///
/// A freshly-acquired `watch` receiver's first `changed()` may fire immediately (the engine hands
/// out a clone pinned at the initial version) — so we must **never rely on `changed()` to deliver
/// the current value**. Each epoch emits a `status()` snapshot *before* awaiting any `changed()`,
/// treating `changed()` purely as a wake source. This closes the missed-edge window on the first
/// device and on every replacement.
///
/// ## Lock discipline
///
/// The backend guard is held only inside the brief blocks that subscribe / snapshot+grab-receiver /
/// re-snapshot — **never** across a `changed()` await — so a watcher never head-of-line blocks a
/// concurrent `up`/`down`/`status`. The snapshot and the receiver are grabbed in the *same* locked
/// block so they describe the same device.
async fn stream_watch(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    backend: &Arc<Mutex<Backend>>,
) -> Result<()> {
    // Subscribe to lifecycle and prefs BEFORE the first snapshot so an up/down or prefs edit
    // (such as clearing a saved exit node on a stopped TUN profile) landing between the snapshot
    // and the subscribe is never lost. Both start synced to the current generation.
    let (mut life, mut prefs) = {
        let be = backend.lock().await;
        (be.watch_lifecycle(), be.watch_prefs())
    };

    // Outer loop: one "device epoch" per iteration. Re-entered whenever the device is replaced
    // (down+up) or torn down (down) — re-deriving the current receiver each time.
    loop {
        // BRIEF LOCK: mark current lifecycle & prefs versions seen, then snapshot status + grab
        // the current device receiver together, so the emitted snapshot and the receivers we then
        // watch describe the same state.
        let (report, mut dev_rx) = {
            let be = backend.lock().await;
            let _ = life.borrow_and_update();
            let _ = prefs.borrow_and_update();
            (be.status().await, be.watch_state_receiver())
        };
        // Emit the snapshot FIRST (never rely on changed() to deliver the value). Write error =
        // client hung up → done.
        if write_response(write_half, &Response::Status(report))
            .await
            .is_err()
        {
            return Ok(());
        }

        match dev_rx.as_mut() {
            // No device this epoch: nothing transitions in the engine, so wait for either a
            // lifecycle change (an `up` installing a device) or a prefs change (e.g. clearing a
            // saved exit node that drops a health warning), then re-derive at the top.
            None => {
                tokio::select! {
                    res = life.changed() => {
                        if res.is_err() {
                            return Ok(()); // lifecycle sender dropped (daemon gone)
                        }
                    }
                    res = prefs.changed() => {
                        if res.is_err() {
                            return Ok(()); // prefs sender dropped (daemon gone)
                        }
                    }
                }
                continue;
            }
            // A device exists: stream its transitions and prefs updates, and break out on a
            // lifecycle change so a replacement device is re-derived by the outer loop.
            Some(rx) => loop {
                tokio::select! {
                    res = rx.changed() => {
                        if res.is_err() {
                            // Device torn down (its watch::Sender dropped). Re-derive at the top:
                            // either a new device exists, or we fall into the None arm and wait.
                            break;
                        }
                        let report = {
                            let be = backend.lock().await;
                            be.status().await
                        };
                        if write_response(write_half, &Response::Status(report))
                            .await
                            .is_err()
                        {
                            return Ok(()); // client hung up
                        }
                    }
                    res = prefs.changed() => {
                        if res.is_err() {
                            return Ok(()); // prefs sender dropped (daemon gone)
                        }
                        let report = {
                            let be = backend.lock().await;
                            let _ = prefs.borrow_and_update();
                            be.status().await
                        };
                        if write_response(write_half, &Response::Status(report))
                            .await
                            .is_err()
                        {
                            return Ok(()); // client hung up
                        }
                    }
                    res = life.changed() => {
                        if res.is_err() {
                            return Ok(()); // lifecycle sender dropped (daemon gone)
                        }
                        // A down+up replaced the device — supersede this epoch; the outer loop
                        // re-derives the new receiver and snapshots it first.
                        break;
                    }
                }
            },
        }
    }
}

/// Stream IPN-bus notifications over a connection — the **masked** `watch` path (the analogue of Go
/// `tailscale debug watch-ipn-bus` / `WatchNotifications`). Emits [`Response::Notify`] frames built on
/// the engine's [`Device::watch_ipn_bus`](tailscale::Device::watch_ipn_bus), surviving device
/// replacement (`down`+`up`), until the client disconnects or the daemon shuts down. The bare-watch
/// counterpart [`stream_watch`] (which streams [`Response::Status`]) is untouched.
///
/// ## Same device-epoch shape as `stream_watch`
///
/// The engine's IPN bus, like its `DeviceState` receiver, is **per-device**: each `up` builds a fresh
/// [`Device`](tailscale::Device) with a fresh bus, and a watch may begin before the first `up` (no
/// device yet). So this mirrors [`stream_watch`]'s two-level structure: subscribe to the backend
/// **lifecycle** ([`Backend::watch_lifecycle`], bumped on every `up`/`down`) first, then per "device
/// epoch" derive the current device, attach a fresh bus watcher, and stream it until a lifecycle
/// change supersedes the epoch (re-derive at the top) or the device's bus closes.
///
/// ## What replaces `stream_watch`'s "snapshot FIRST" rule
///
/// `stream_watch` must emit a `status()` snapshot before awaiting `changed()` because a freshly-cloned
/// `watch` receiver's first `changed()` may not deliver the current value. The IPN bus has no such
/// hazard: the `mask` ([`NotifyWatchOpt::INITIAL_STATE`](tailscale::NotifyWatchOpt::INITIAL_STATE) /
/// [`INITIAL_NETMAP`](tailscale::NotifyWatchOpt::INITIAL_NETMAP)) front-loads the current state/peer
/// set as the watcher's first [`Notify`](tailscale::Notify) on subscribe (Go's `NotifyInitialState` /
/// `NotifyInitialNetMap`). So each new epoch re-subscribes WITH the mask and the engine re-delivers a
/// fresh initial snapshot for the replacement device — no manual snapshot needed here.
///
/// All that a watch asked for at the start goes out on ONE frame, as Go builds one initial notify:
/// a client that reads a single frame has everything. So does a resumed watch.
///
/// The DAEMON-built feeds do need a manual front-load. Two do not depend on a device: prefs
/// (Go `NotifyInitialPrefs`) and the effective system policy (Go `NotifySysPolicyChanges`, whose
/// documented contract is that the first notify — sent immediately — carries the current snapshot).
/// Neither is tied to a device epoch: prefs change on a down node, and policy is resolved from the
/// process-global registry rather than the netmap, so both are also served on the device-less arm.
///
/// The third — the exit-node suggestion (Go `NotifyInitialSuggestedExitNode`) — is the exception: it
/// cannot be computed without a live device, so its front-load runs INSIDE the first epoch, once the
/// device is in hand. It runs once per subscription, as Go builds its initial notify once, and only
/// if that first epoch has a device: no device means no netmap, which is Go's `ErrNoPreferredDERP`,
/// so the field is absent. A replacement device is not front-loaded again; its recompute task pushes
/// the pick if it moved. Later suggestion changes reach EVERY masked watch, whatever its mask, as Go
/// sends them to `allClients`.
///
/// A fourth daemon-built front-load, the `initial_status` snapshot (Go `NotifyInitialStatus`), is
/// ordered against the engine's bus rather than ahead of it, and is never repeated, not even for a
/// replacement device. While the first frame needs the engine, the first epoch subscribes the bus widened to
/// `INITIAL_STATE | INITIAL_NETMAP`, waits for that subscription's initial frame (the point at which
/// the bus task has read the engine's cells), and only then takes the snapshot. With no device, or when the bus subscribe fails, there is no bus to order
/// against and the snapshot goes out at once. What that order guarantees, and the one window it
/// leaves, is documented on
/// [`NotifyView::initial_status`](crate::localapi::NotifyView::initial_status).
///
/// ## A reader that falls behind is told once and disconnected (Go `ipn/ipnlocal/local.go:4409-4460`)
///
/// Frames are written to the socket inline, so a slow client stalls bus reads and the engine's
/// 128-deep per-watcher queue fills. As in Go's `closeLaggingWatchSessionLocked`, the engine stops
/// that watcher, discards its stale backlog, and reports lag on [`IpnBusWatcher::recv`]. On lag,
/// this function drops the watcher (and any strong device handle), writes one terminal
/// [`NotifyView::error`](crate::localapi::NotifyView::error) frame carrying
/// `"IPN bus consumer fell behind; closing watch"`, and returns so the stream closes with EOF and
/// the client knows to re-subscribe with a fresh snapshot. Ordinary bus closure or device
/// replacement still keeps the watch open; on lifecycle turnover, the retiring watcher is probed
/// once non-blockingly so a ready lag report is not masked by scheduler choice.
///
/// The daemon-built prefs, policy and exit-node-suggestion feeds are not affected: they ride
/// `tokio::sync::watch`, which coalesces to the latest value instead of dropping an entry, so a slow
/// reader loses nothing.
///
/// ## Lock discipline (the load-bearing rule)
///
/// The backend guard is held only for the brief `watch_lifecycle()` subscribe and the brief
/// `device_handle()` clone — **never** across `dev.watch_ipn_bus(mask).await` (which is async and
/// constructs the per-watcher channel) nor across the bus reads or `life.changed()`. We clone the
/// device `Arc` out under the lock, drop the lock, then subscribe + stream off-lock — exactly the
/// "clone the work out, drop the lock" discipline [`stream_nc`] and the other slow engine calls use —
/// so a notify watcher never head-of-line blocks a concurrent `up`/`down`/`status`.
///
/// One bool per `Request::Watch` mask field, destructured at the single call site, so the argument
/// list grows with the mask rather than hiding it behind a struct that would mirror the request.
#[allow(clippy::too_many_arguments)]
async fn stream_notify(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    backend: &Arc<Mutex<Backend>>,
    mut session: NotifySession,
    initial_state: bool,
    initial_netmap: bool,
    prefs: bool,
    policy: bool,
    suggested_exit_node: bool,
    initial_status: bool,
    peer_changes: bool,
    peer_patches: bool,
    suspend_when_behind: bool,
    initial_health: bool,
    health_actions: bool,
    initial_outgoing_files: bool,
    engine_feeds: EngineFeeds,
    resume_notify: Option<Arc<tokio::sync::Notify>>,
) -> Result<()> {
    use tailscale::NotifyWatchOpt;

    // Go ipn/ipnlocal/local.go:4077-4088: initial status populates per-peer entries only when the
    // watcher subscribed to peer deltas (`NotifyPeerChanges | NotifyPeerPatches`).
    let want_initial_peers = peer_changes || peer_patches;

    // Translate the request's ENGINE mask bools into the engine's `NotifyWatchOpt` once (the same mask
    // is re-applied to every epoch's fresh subscription so a replacement device front-loads its
    // snapshot too). `empty()` carries no initial snapshot; each requested bit adds its front-load
    // or peer-delta mode. (`prefs` and `policy` are daemon-built, NOT engine bits, so they are
    // handled separately below.)
    let mut mask = engine_watch_mask(initial_state, initial_netmap, peer_changes, peer_patches);
    if engine_feeds.peer_wireguard_state {
        // Go ipn/backend.go:207-212 (`NotifyPeerWireGuardState`, 1 << 18).
        mask = mask | NotifyWatchOpt::PEER_WIREGUARD_STATE;
    }

    // Subscribe to lifecycle, prefs-change ticks and exit-node-suggestion pushes BEFORE deriving the
    // first device so a change landing between the device clone and the subscribe is never lost
    // (`subscribe()` starts synced) — the same ordering `stream_watch` relies on. Both daemon-built
    // watchers are independent of the device epoch (prefs change whether or not the node is up, and a
    // suggestion published by another connection outlives this epoch), so they live across the outer
    // loop and are selected in BOTH the device-present and device-absent arms. A prefs tick sends the
    // prefs only when the `prefs` bit is set; suggestion pushes are served to every masked watcher,
    // because Go sends a changed suggestion to `allClients` whatever their mask.
    // So is the list of outgoing files.
    // `checks_seen` is how often this watch knows update checks to have been turned on: once more
    // sends the known version again.
    let (mut life, mut prefs_rx, mut suggested_rx, mut outgoing_rx) = {
        let be = backend.lock().await;
        (
            be.watch_lifecycle(),
            be.watch_prefs(),
            be.watch_suggested_exit_node(),
            be.outgoing_files().subscribe(),
        )
    };
    let mut checks_seen = prefs_rx.borrow().checks_turned_on();
    // The policy registry is process-global (like Go's `rsop` store list), so its tick channel is
    // subscribed WITHOUT the backend lock — but still before the first device is derived, for the same
    // reason: a reload landing between here and the first select must not be lost.
    let mut policy_rx = Backend::watch_policy();

    // `session` is one identity per connection, minted by the caller before the first frame and kept
    // across device epochs: the session id goes out once, on whichever frame is written first.

    // Everything the watch asked for at the start goes out on one frame, as Go builds one initial
    // notify (`ipn/ipnlocal/local.go:4099-4152`). Until [`send_front_load`] writes it, the session
    // collects what the feeds emit.
    session.collect_front_load();
    // The mask bits that make Go send an initial notify even when it has nothing to say but the
    // version (`initialBits` there).
    let initial = initial_state
        || prefs
        || initial_status
        || suggested_exit_node
        || policy
        || engine_feeds.initial_client_version
        || engine_feeds.peer_wireguard_state;
    // Whether part of that frame comes from the engine's bus.
    let engine_initial_wanted =
        initial_status || initial_state || initial_netmap || engine_feeds.peer_wireguard_state;

    // `initial_status` front-load (Go `NotifyInitialStatus`): owed until the first epoch sends it,
    // then never again (Go carries it in the first `Notify` only).
    let mut status_pending = initial_status;
    // `suggested_exit_node` front-load (Go `NotifyInitialSuggestedExitNode`): owed until the first
    // epoch settles it, then never again. Go builds its initial notify once per subscription.
    let mut suggestion_pending = suggested_exit_node;
    // `initial_health` front-load (Go `NotifyInitialHealthState`, `ipn/ipnlocal/local.go:4126-4128`)
    // plus last-emitted health state for ongoing change detection.
    let mut health_pending = initial_health;
    let mut last_health: Option<tailscale::HealthState> = None;
    // `initial_outgoing_files` front-load (Go `NotifyInitialOutgoingFiles`): owed to the first epoch.
    let mut outgoing_pending = initial_outgoing_files;
    // `initial_client_version` front-load (Go `NotifyInitialClientVersion`): owed to the first frame,
    // with a device or without. `seen_version` is the last version the daemon knew when this watch
    // looked, `None` before the first epoch: a version that came while no watcher was attached is told
    // by comparing with it. `version_dev` is the device of the last epoch that had one: what control
    // tells a later device is news, even if it is the same version.
    let mut version_pending = engine_feeds.initial_client_version;
    let mut seen_version: Option<Option<tailscale::ClientVersion>> = None;
    let mut version_dev: std::sync::Weak<tailscale::Device> = std::sync::Weak::new();
    // Go polls the engine every 2 seconds for as long as the watch lives, from 2 seconds after it
    // started (`ipn/ipnlocal/local.go:4239-4252`).
    let mut engine_tick = engine_feeds.engine_updates.then(engine_updates_interval);
    // The device of the last epoch, to tell its successor from the same device attached again.
    let mut last_dev: std::sync::Weak<tailscale::Device> = std::sync::Weak::new();

    // Go `ResumeWatchNotifications` (`ipn/ipnlocal/local.go:4199-4208`): the client starts over
    // from the initial notification, session id included, and new notifications follow. The owed
    // front-loads are re-armed; the engine's own (state) comes with the next epoch's watcher, which
    // is subscribed with the same mask.
    macro_rules! replay_initial {
        () => {
            session.replay();
            session.collect_front_load();
            life.borrow_and_update();
            checks_seen = prefs_rx.borrow_and_update().checks_turned_on();
            policy_rx.borrow_and_update();
            suggested_rx.borrow_and_update();
            status_pending = initial_status;
            suggestion_pending = suggested_exit_node;
            health_pending = initial_health;
            last_health = None;
            outgoing_rx.borrow_and_update();
            outgoing_pending = initial_outgoing_files;
            version_pending = engine_feeds.initial_client_version;
            // As at the start: what is known by now is only for a watch that asked for it.
            seen_version = None;
        };
    }

    // Outer loop: one "device epoch" per iteration. Re-entered whenever the device is replaced
    // (down+up) or torn down (down) — re-deriving the current device + a fresh bus watcher each time.
    loop {
        // BRIEF LOCK: clone the live device handle out, then DROP the lock before any await. The
        // `watch_ipn_bus` subscribe (async) and the subsequent streaming MUST run off-lock.
        let dev = { backend.lock().await.device_handle() };

        // Stopping a node removes its WireGuard peers, which Go reports as state `none` for each one.
        // Here the engine and its bus are gone by then, so the daemon says it.
        let this_dev = dev.as_ref().map(Arc::downgrade).unwrap_or_default();
        if !this_dev.ptr_eq(&last_dev) {
            last_dev = this_dev;
            // While the first frame is put together, [`send_front_load`] does it.
            if !session.is_collecting()
                && let Some(gone) = session.end_peer_states()
            {
                // No device handle is held over a socket write.
                drop(dev);
                if write_notify(write_half, &mut session, gone).await.is_err() {
                    return Ok(()); // client hung up
                }
                continue;
            }
        }

        let Some(dev) = dev else {
            // A version that the device that went had is news to this watch, if it went before the
            // watch could tell of it. One that was known before the watch is not: the first frame has
            // it for a watch that asked.
            let known = backend.lock().await.last_client_version();
            let missed = seen_version.as_ref().is_some_and(|seen| *seen != known);
            seen_version = Some(known.clone());
            if missed
                && emit_client_version_frame(write_half, &mut session, backend, known)
                    .await
                    .is_err()
            {
                return Ok(()); // client hung up
            }
            // No bus to order an owed status snapshot against, so it goes out now. An `up` landing
            // after it still wakes `life`, which was subscribed before the snapshot was taken.
            if std::mem::take(&mut status_pending)
                && emit_initial_status(write_half, &mut session, backend, None, want_initial_peers)
                    .await
                    .is_err()
            {
                return Ok(()); // client hung up
            }
            // `initial_health` front-load on a device-less daemon (Go `NotifyInitialHealthState`,
            // `ipn/ipnlocal/local.go:4126-4128`). Also emit a cleared health frame if a previous
            // epoch had reported warnings and the device is now gone.
            let cur_health = current_health_state(None, health_actions);
            if std::mem::take(&mut health_pending)
                || last_health.as_ref().is_some_and(|prev| prev != &cur_health)
            {
                last_health = Some(cur_health.clone());
                if emit_health_frame(write_half, &mut session, cur_health)
                    .await
                    .is_err()
                {
                    return Ok(()); // client hung up
                }
            } else if last_health.is_none() {
                last_health = Some(cur_health);
            }
            if std::mem::take(&mut outgoing_pending)
                && emit_outgoing_files_frame(write_half, &mut session, &mut outgoing_rx)
                    .await
                    .is_err()
            {
                return Ok(()); // client hung up
            }
            // No engine frame is coming, so the first frame goes out with what there is: a client
            // that reads one frame for its session id, as a foreground `serve` does, is not left
            // waiting for an `up`.
            if send_front_load(
                write_half,
                &mut session,
                backend,
                prefs,
                policy,
                initial,
                &mut version_pending,
            )
            .await
            .is_err()
            {
                return Ok(()); // client hung up
            }
            // No device, so no netmap: Go's `suggestExitNodeLocked` fails with `ErrNoPreferredDERP`
            // and its initial notify carries no suggestion. The front-load is settled as absent.
            suggestion_pending = false;
            // No device this epoch: nothing to stream from the bus. Wait for the next lifecycle change
            // — but ALSO keep serving prefs ticks (prefs can change while the node is down, e.g. a
            // `set` on a down node), so a watcher isn't deaf between epochs.
            tokio::select! {
                res = life.changed() => {
                    if res.is_err() {
                        return Ok(()); // lifecycle sender dropped (daemon gone)
                    }
                    continue; // re-derive at the top (an `up` may now have installed a device)
                }
                res = prefs_rx.changed() => {
                    if res.is_err() {
                        return Ok(()); // prefs sender dropped (daemon gone)
                    }
                    if serve_prefs_tick(
                        write_half,
                        &mut session,
                        backend,
                        prefs,
                        &mut prefs_rx,
                        &mut checks_seen,
                    )
                    .await
                    .is_err()
                    {
                        return Ok(()); // client hung up
                    }
                    continue; // still no device — loop back to the device-derive/wait
                }
                // Policy ticks are served on the device-less path too: policy is resolved from the
                // registry, not the netmap, so a policy change on a down node is just as real as one
                // on a running node. (A tick only ever means the effective policy MOVED — see
                // `syspolicy::reload_and_publish` — so every frame emitted here carries new rows.)
                res = policy_rx.changed(), if policy => {
                    if res.is_err() {
                        return Ok(()); // policy sender dropped (process gone)
                    }
                    if emit_policy_frame(write_half, &mut session).await.is_err() {
                        return Ok(()); // client hung up
                    }
                    continue; // still no device — loop back to the device-derive/wait
                }
                // Suggestion pushes are served here too. Nothing can compute a suggestion while this
                // watcher has no device, but the backend is shared: a concurrent `up` can publish
                // before this loop re-derives, and a watcher that was deaf between epochs would miss
                // it.
                res = suggested_rx.changed() => {
                    if res.is_err() {
                        return Ok(()); // suggestion sender dropped (daemon gone)
                    }
                    let id = suggested_rx.borrow_and_update().clone();
                    if emit_suggested_exit_node_frame(write_half, &mut session, &id).await.is_err() {
                        return Ok(()); // client hung up
                    }
                    continue; // still no device — loop back to the device-derive/wait
                }
                // A send that outlived its device still reports how it ended.
                res = outgoing_rx.changed() => {
                    if res.is_err()
                        || emit_outgoing_files_frame(write_half, &mut session, &mut outgoing_rx)
                            .await
                            .is_err()
                    {
                        return Ok(()); // daemon gone, or client hung up
                    }
                    continue; // still no device — loop back to the device-derive/wait
                }
                // Go's engine outlives a `down` and answers with zeros.
                () = next_engine_tick(engine_tick.as_mut()) => {
                    if emit_engine_frame(write_half, &mut session, None).await.is_err() {
                        return Ok(()); // client hung up
                    }
                    continue; // still no device — loop back to the device-derive/wait
                }
                () = async {
                    if let Some(r) = resume_notify.as_ref() {
                        r.notified().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    // Go `ResumeWatchNotifications` (`ipn/ipnlocal/local.go:4176-4210`): replay
                    // the initial snapshot even while no device is installed.
                    replay_initial!();
                    continue;
                }
            }
        };

        // `suggested_exit_node` front-load (Go `NotifyInitialSuggestedExitNode`): compute this
        // device's suggestion and send this client THAT computation's answer — the id, `""` when no
        // candidate is eligible, nothing when the computation failed — as Go's initial notify does
        // (`if en, err := b.suggestExitNodeLocked(); err == nil { ini.SuggestedExitNode = &en.ID }`).
        // The computation also publishes to EVERY watcher when the answer differs from the last one.
        // It computes only in `Running` and is time-bounded, because it runs before the bus watcher
        // below is attached: a `NeedsLogin` engine would otherwise hold back the state frame and the
        // login URL until the node was authorised (see `Backend::front_load_suggested_exit_node`).
        //
        // While the status snapshot is owed it runs after the snapshot instead (below).
        let dev = if suggestion_pending && !status_pending {
            suggestion_pending = false;
            let (weak, response) = released_after(dev, async |d| {
                Backend::front_load_suggested_exit_node(d).await
            })
            .await;
            if emit_suggested_exit_node_front_load(
                write_half,
                &mut session,
                backend,
                response,
                &mut suggested_rx,
            )
            .await
            .is_err()
            {
                return Ok(()); // client hung up
            }
            // The device may have been replaced while the publish waited for the lock.
            let Some(dev) = weak.upgrade() else {
                continue;
            };
            dev
        } else {
            dev
        };

        // Attach a fresh IPN-bus watcher OFF-LOCK. The mask front-loads this device's current
        // state/peer set as the first `Notify` (so a replacement device re-snapshots). On failure the
        // device is already gone/closing — fall through to wait on the next lifecycle change.
        //
        // While the first frame is owed something from the engine, the engine is also asked for its
        // initial state and netmap. The engine always sends that frame, because the state is always
        // set, and it sends it once its bus task has read the engine's cells: every change after that
        // point is queued on this watcher. `watch_ipn_bus` returning means only that the task was
        // spawned, so this frame is the one signal that a snapshot taken now cannot lose a later
        // transition.
        let await_engine = session.is_collecting() && engine_initial_wanted;
        let bus_mask = if await_engine {
            mask | NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::INITIAL_NETMAP
        } else {
            mask
        };
        let watcher = match dev.watch_ipn_bus(bus_mask).await {
            Ok(w) => w,
            Err(e) => {
                tracing::debug!(error = %e, "watch_ipn_bus failed; awaiting lifecycle change");
                // The handle goes back before anything waits on the backend lock or on a lifecycle
                // change: a teardown holds that lock while it stops the device.
                let weak = Arc::downgrade(&dev);
                drop(dev);
                // No bus to order against: an owed snapshot does not wait for the next change.
                if std::mem::take(&mut status_pending) {
                    if emit_initial_status(
                        write_half,
                        &mut session,
                        backend,
                        None,
                        want_initial_peers,
                    )
                    .await
                    .is_err()
                    {
                        return Ok(()); // client hung up
                    }
                    if std::mem::take(&mut suggestion_pending)
                        && let Some(dev) = weak.upgrade()
                    {
                        let (_, response) = released_after(dev, async |d| {
                            Backend::front_load_suggested_exit_node(d).await
                        })
                        .await;
                        if emit_suggested_exit_node_front_load(
                            write_half,
                            &mut session,
                            backend,
                            response,
                            &mut suggested_rx,
                        )
                        .await
                        .is_err()
                        {
                            return Ok(()); // client hung up
                        }
                    }
                }
                if std::mem::take(&mut outgoing_pending)
                    && emit_outgoing_files_frame(write_half, &mut session, &mut outgoing_rx)
                        .await
                        .is_err()
                {
                    return Ok(()); // client hung up
                }
                // No engine frame is coming either.
                if send_front_load(
                    write_half,
                    &mut session,
                    backend,
                    prefs,
                    policy,
                    initial,
                    &mut version_pending,
                )
                .await
                .is_err()
                {
                    return Ok(()); // client hung up
                }
                tokio::select! {
                    res = life.changed() => {
                        if res.is_err() {
                            return Ok(());
                        }
                    }
                    res = outgoing_rx.changed() => {
                        if res.is_err()
                            || emit_outgoing_files_frame(write_half, &mut session, &mut outgoing_rx)
                                .await
                                .is_err()
                        {
                            return Ok(()); // daemon gone, or client hung up
                        }
                    }
                    () = next_engine_tick(engine_tick.as_mut()) => {
                        if emit_engine_frame(write_half, &mut session, weak.upgrade())
                            .await
                            .is_err()
                        {
                            return Ok(()); // client hung up
                        }
                    }
                    () = async {
                        if let Some(r) = resume_notify.as_ref() {
                            r.notified().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        replay_initial!();
                    }
                }
                continue;
            }
        };
        // Release the device Arc before parking on the selects below: holding it would keep a stopped
        // engine in memory after a concurrent `down`. The watcher reads cloned `watch` receivers internally, so it
        // does not need our `Arc` to keep streaming. A `Weak` stays behind so a netmap tick can ask
        // THIS epoch's device for its self node (Go `Notify.SelfChange`) without keeping the engine
        // alive between ticks. `had_self` records whether this epoch has already given us one: the
        // engine's self-node cell is never cleared once set, so from then on the query cannot wait.
        let epoch_dev = Arc::downgrade(&dev);
        let mut had_self = false;
        let mut versions = dev.watch_client_version();

        let watcher = if await_engine {
            // Prompt by construction: the bus task pushes its initial frame into a fresh channel as
            // soon as it runs, or ends (closing the channel) if the runtime is already shutting down.
            // If the watcher already lagged before the baseline could be read, either suspend (when
            // `suspend_when_behind` is set) or end the watch with one terminal error frame.
            let (watcher, dev, first) =
                match recv_first_frame(watcher, dev, write_half, &mut session, suspend_when_behind)
                    .await
                {
                    FirstFrameOutcome::Ready(w, d, f) => (w, d, f),
                    FirstFrameOutcome::Suspended => {
                        let Some(resume) = resume_notify.as_ref() else {
                            return Ok(());
                        };
                        resume.notified().await;
                        replay_initial!();
                        continue;
                    }
                    FirstFrameOutcome::Done => return Ok(()),
                };
            let bus_closed = first.is_none();
            // Forward only the parts of the engine's front-load this client asked for.
            let engine_initial = match first {
                Some(notify) => {
                    let mut notify =
                        retain_requested_initial(*notify, initial_state, initial_netmap);
                    keep_running_while_logging_in(&mut notify, &dev).await;
                    let self_change = if notify.self_change.is_none() && notify.net_map.is_some() {
                        ipn::fetch_self_report(&dev, had_self).await
                    } else {
                        None
                    };
                    had_self |= notify.self_change.is_some() || self_change.is_some();
                    project_notify(notify, self_change)
                }
                None => None,
            };
            // The status frames and the publish below wait for the backend lock, which a teardown
            // holds while it stops the device: the handle goes back first.
            drop(dev);
            let sent = if std::mem::take(&mut status_pending) {
                emit_initial_status(
                    write_half,
                    &mut session,
                    backend,
                    engine_initial,
                    want_initial_peers,
                )
                .await
            } else if let Some(view) = engine_initial {
                write_notify(write_half, &mut session, view).await
            } else {
                Ok(())
            };
            if sent.is_err() {
                return Ok(()); // client hung up
            }
            // A suggestion still owed is computed on a brief upgrade of the weak handle.
            let response = if std::mem::take(&mut suggestion_pending)
                && let Some(dev) = epoch_dev.upgrade()
            {
                released_after(dev, async |d| {
                    Backend::front_load_suggested_exit_node(d).await
                })
                .await
                .1
            } else {
                None
            };
            if emit_suggested_exit_node_front_load(
                write_half,
                &mut session,
                backend,
                response,
                &mut suggested_rx,
            )
            .await
            .is_err()
            {
                return Ok(()); // client hung up
            }
            if bus_closed {
                if send_front_load(
                    write_half,
                    &mut session,
                    backend,
                    prefs,
                    policy,
                    initial,
                    &mut version_pending,
                )
                .await
                .is_err()
                {
                    return Ok(()); // client hung up
                }
                continue; // re-derive at the top, exactly as the epoch loop does on a closed bus
            }
            watcher
        } else {
            drop(dev);
            watcher
        };

        // `initial_health` front-load (Go `NotifyInitialHealthState`,
        // `ipn/ipnlocal/local.go:4126-4128`) or health delta on device reattach.
        {
            let cur_health = current_health_state(epoch_dev.upgrade().as_deref(), health_actions);
            if std::mem::take(&mut health_pending)
                || last_health.as_ref().is_some_and(|prev| prev != &cur_health)
            {
                last_health = Some(cur_health.clone());
                if emit_health_frame(write_half, &mut session, cur_health)
                    .await
                    .is_err()
                {
                    return Ok(()); // client hung up
                }
            } else if last_health.is_none() {
                last_health = Some(cur_health);
            }
        }

        if std::mem::take(&mut outgoing_pending)
            && emit_outgoing_files_frame(write_half, &mut session, &mut outgoing_rx)
                .await
                .is_err()
        {
            return Ok(()); // client hung up
        }

        // A client version that is new since the last epoch.
        {
            // Of this device or, while control has told it nothing, of one before it, which can have
            // gone before the watch could tell of it. Read before the device's own, so that a version
            // that comes in between goes out once.
            let known = backend.lock().await.last_client_version();
            let version = versions.borrow_and_update().clone();
            let later_dev = !epoch_dev.ptr_eq(&version_dev);
            version_dev = epoch_dev.clone();
            let told = version.is_some() && later_dev;
            let known = version.or(known);
            let missed = seen_version
                .as_ref()
                .is_some_and(|seen| told || *seen != known);
            seen_version = Some(known.clone());
            if missed
                && emit_client_version_frame(write_half, &mut session, backend, known)
                    .await
                    .is_err()
            {
                return Ok(()); // client hung up
            }
        }

        if send_front_load(
            write_half,
            &mut session,
            backend,
            prefs,
            policy,
            initial,
            &mut version_pending,
        )
        .await
        .is_err()
        {
            return Ok(()); // client hung up
        }

        // Stream this epoch's notifications until the bus closes or a lifecycle change supersedes
        // it (re-derive at the top), the watcher suspends, or the watch is over.
        let end = stream_epoch(
            watcher,
            &epoch_dev,
            had_self,
            write_half,
            &mut session,
            backend,
            EpochFeeds {
                life: &mut life,
                prefs_rx: &mut prefs_rx,
                policy_rx: &mut policy_rx,
                suggested_rx: &mut suggested_rx,
                outgoing_rx: &mut outgoing_rx,
                prefs,
                policy,
                suspend_when_behind,
                health_actions,
                last_health: &mut last_health,
                versions: Some(versions),
                seen_version: &mut seen_version,
                checks_seen: &mut checks_seen,
                engine_tick: engine_tick.as_mut(),
                resume: resume_notify.as_ref(),
            },
        )
        .await;
        match end {
            EpochEnd::Reattach => {}
            EpochEnd::Suspended => {
                // Go ipn/ipnlocal/local.go:4183-4210,4462-4475: stay open and drop all updates
                // until `resume_ipn_bus` wakes this session, then replay initial front-loads.
                let Some(resume) = resume_notify.as_ref() else {
                    return Ok(());
                };
                resume.notified().await;
                replay_initial!();
            }
            // `resume_ipn_bus` on a session that is not suspended: Go drops what is queued and
            // replays the initial notification all the same (`ipn/ipnlocal/local.go:4176-4210`).
            // Consuming the wake-up here also keeps it from resuming a later suspension that the
            // client never asked to end.
            EpochEnd::Resumed => {
                replay_initial!();
            }
            EpochEnd::Done => return Ok(()),
        }
    }
}

/// The mask bits of a watch that read the engine: Go `NotifyWatchEngineUpdates`,
/// `NotifyInitialClientVersion` and `NotifyPeerWireGuardState` (`ipn/backend.go:86,121,212`).
#[derive(Clone, Copy, Default)]
struct EngineFeeds {
    engine_updates: bool,
    initial_client_version: bool,
    peer_wireguard_state: bool,
}

/// How often a watch with `engine_updates` gets the engine's counters (Go
/// `ipn/ipnlocal/local.go:4242`).
const ENGINE_UPDATES_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

fn engine_updates_interval() -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::now() + ENGINE_UPDATES_EVERY,
        ENGINE_UPDATES_EVERY,
    );
    // A slow reader gets fewer frames, not a burst of them.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

/// The next tick, or never for a watch without `engine_updates`.
async fn next_engine_tick(interval: Option<&mut tokio::time::Interval>) {
    match interval {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

/// How one device epoch of [`stream_notify`] ended.
enum EpochEnd {
    /// The device's bus closed normally, or a lifecycle tick superseded this epoch without lag:
    /// re-derive the device and attach a fresh watcher.
    Reattach,
    /// The watcher fell behind with `suspend_when_behind` set and emitted a `suspended: true`
    /// frame; wait for `resume_ipn_bus` before replaying initial snapshots and reattaching.
    Suspended,
    /// `resume_ipn_bus` arrived while the watcher was live: drop it, replay the initial snapshots
    /// and reattach.
    Resumed,
    /// The watch is over: the client hung up, the daemon is shutting down, or the watcher lagged
    /// and its terminal frame went out.
    Done,
}

/// Outcome of reading the first engine frame while `initial_status` is owed.
enum FirstFrameOutcome<W, D> {
    Ready(W, D, Option<Box<tailscale::Notify>>),
    Suspended,
    Done,
}

/// The daemon-side feeds a device epoch selects on next to the engine's bus.
struct EpochFeeds<'a> {
    life: &'a mut tokio::sync::watch::Receiver<u64>,
    prefs_rx: &'a mut tokio::sync::watch::Receiver<PrefsTick>,
    policy_rx: &'a mut tokio::sync::watch::Receiver<()>,
    suggested_rx: &'a mut tokio::sync::watch::Receiver<String>,
    outgoing_rx: &'a mut tokio::sync::watch::Receiver<Vec<crate::localapi::OutgoingFileView>>,
    prefs: bool,
    policy: bool,
    suspend_when_behind: bool,
    /// Preserve `PrimaryAction` on structured health warnings (`NotifyHealthActions`,
    /// Go `ipn/ipnlocal/local.go:3974-3978,4217-4237`).
    health_actions: bool,
    /// Last structured `HealthState` baseline for this watch session; when an engine bus event
    /// coincides with a health change, a structured `NotifyView::health` frame is emitted.
    last_health: &'a mut Option<tailscale::HealthState>,
    /// The versions control offers this node, on this epoch's device. `None` once that ended.
    versions: Option<tokio::sync::watch::Receiver<Option<tailscale::ClientVersion>>>,
    /// The last version this watch knows of.
    seen_version: &'a mut Option<Option<tailscale::ClientVersion>>,
    /// How often this watch knows update checks to have been turned on.
    checks_seen: &'a mut u64,
    /// The 2-second tick of `engine_updates`, when the watch asked for it.
    engine_tick: Option<&'a mut tokio::time::Interval>,
    /// This session's `resume_ipn_bus` signal, when it has a session id.
    resume: Option<&'a Arc<tokio::sync::Notify>>,
}

/// Receive a device epoch's first engine frame while the `initial_status` snapshot is owed.
///
/// Returns the watcher and the device handle back with the frame (`None` when the bus closed). If
/// the watcher lagged instead, both are dropped before the socket write: when `suspend_when_behind`
/// is set, a single `suspended: true` frame goes out and `FirstFrameOutcome::Suspended` is returned
/// (`ipn/ipnlocal/local.go:4462-4475`); otherwise one terminal error frame goes out and
/// `FirstFrameOutcome::Done` is returned (`ipn/ipnlocal/local.go:4451-4459`).
async fn recv_first_frame<W: BusWatcher, D>(
    mut watcher: W,
    dev: D,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    suspend_when_behind: bool,
) -> FirstFrameOutcome<W, D> {
    match watcher.recv_bus().await {
        Ok(first) => FirstFrameOutcome::Ready(watcher, dev, first.map(Box::new)),
        Err(message) => {
            drop(watcher);
            drop(dev);
            if suspend_when_behind {
                if finish_suspended(write_half, session).await.is_ok() {
                    FirstFrameOutcome::Suspended
                } else {
                    FirstFrameOutcome::Done
                }
            } else {
                let _ = finish_lagged(write_half, session, message).await;
                FirstFrameOutcome::Done
            }
        }
    }
}

/// Stream one device epoch's notifications from `watcher`, and the daemon-built prefs, policy and
/// suggestion ticks next to them, until the epoch or the watch ends.
///
/// The watcher is owned here so a lag can drop it before the terminal frame is written (Go
/// `ipn/ipnlocal/local.go:4451-4459`): the queued notifications are released before the socket
/// write is awaited. `epoch_dev` is this epoch's device, held weakly so it is not kept alive across
/// a `down`; a netmap tick upgrades it to fetch the self node.
async fn stream_epoch<W: BusWatcher>(
    mut watcher: W,
    epoch_dev: &std::sync::Weak<tailscale::Device>,
    mut had_self: bool,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    feeds: EpochFeeds<'_>,
) -> EpochEnd {
    let EpochFeeds {
        life,
        prefs_rx,
        policy_rx,
        suggested_rx,
        outgoing_rx,
        prefs,
        policy,
        suspend_when_behind,
        health_actions,
        last_health,
        mut versions,
        seen_version,
        checks_seen,
        mut engine_tick,
        resume,
    } = feeds;
    loop {
        let resumed = async {
            match resume {
                Some(resume) => resume.notified().await,
                None => std::future::pending().await,
            }
        };
        let event = tokio::select! {
            event = next_notify_loop_event(
                &mut watcher,
                life,
                prefs_rx,
                policy_rx,
                suggested_rx,
                policy,
            ) => event,
            () = resumed => NotifyLoopEvent::Resumed,
            // Armed for every masked watcher: Go sends the list to all clients.
            res = outgoing_rx.changed() => match res {
                Ok(()) => NotifyLoopEvent::OutgoingFiles,
                Err(_) => NotifyLoopEvent::Shutdown,
            },
            // Armed for every masked watcher too: Go sends a version to all clients.
            res = async {
                match versions.as_mut() {
                    Some(versions) => versions.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if res.is_err() {
                    // The device is going away. Its bus or the lifecycle ends the epoch.
                    versions = None;
                    continue;
                }
                NotifyLoopEvent::ClientVersion
            }
            () = next_engine_tick(engine_tick.as_deref_mut()) => NotifyLoopEvent::EngineTick,
        };
        match event {
            // The device's bus closed normally, or a lifecycle tick superseded this epoch without
            // lag. Re-derive at the top: either a new device exists, or we fall into the None arm
            // and wait.
            NotifyLoopEvent::Reattach => return EpochEnd::Reattach,
            // `resume_ipn_bus` while live: drop the watcher and what it queued, then replay.
            NotifyLoopEvent::Resumed => {
                drop(watcher);
                return EpochEnd::Resumed;
            }
            // A daemon watch sender dropped (daemon shutting down).
            NotifyLoopEvent::Shutdown => return EpochEnd::Done,
            // Queue overflow: drop the watcher before awaiting the socket write. When
            // `suspend_when_behind` is set, emit one `suspended: true` frame and pause until
            // `resume_ipn_bus` (Go ipn/ipnlocal/local.go:4462-4475); otherwise send one terminal
            // error frame and close (Go ipn/ipnlocal/local.go:4451-4459).
            NotifyLoopEvent::Lagged(message) => {
                drop(watcher);
                if suspend_when_behind {
                    return if finish_suspended(write_half, session).await.is_ok() {
                        EpochEnd::Suspended
                    } else {
                        EpochEnd::Done
                    };
                }
                let _ = finish_lagged(write_half, session, message).await;
                return EpochEnd::Done;
            }
            NotifyLoopEvent::Notify(mut notify) => {
                if let Some(dev) = epoch_dev.upgrade() {
                    keep_running_while_logging_in(&mut notify, &dev).await;
                }
                // Go re-sends the self node on netmap / self updates (`SelfChange`). The engine
                // now delivers `notify.self_change` directly on self-node changes (including for
                // delta watchers that receive no `net_map` tick). Only fall back to fetching
                // `dev.self_node()` when a legacy `net_map` frame arrives without `self_change`.
                let self_change = if notify.self_change.is_some() || notify.net_map.is_none() {
                    None
                } else if let Some(dev) = epoch_dev.upgrade() {
                    ipn::fetch_self_report(&dev, had_self).await
                } else {
                    None
                };
                had_self |= notify.self_change.is_some() || self_change.is_some();
                let Some(view) = project_notify(*notify, self_change) else {
                    // An all-empty Notify never occurs (the engine's bus skips empties), but if
                    // one ever arrived there is nothing to send — skip it rather than emit a
                    // meaningless frame.
                    continue;
                };
                if write_notify(write_half, session, view).await.is_err() {
                    return EpochEnd::Done; // client hung up
                }
                // Check non-blocking engine health after each bus event; emit a structured
                // `NotifyView::health` frame whenever visible warnings changed
                // (Go `ipn/backend.go:512-515`, `health/state.go:22-55`).
                // The snapshot is taken in its own closure so the upgraded Device is dropped before
                // the write is awaited: a stalled reader must not keep the engine alive past a
                // `down` (the epoch-start path above releases its upgrade the same way).
                let cur_health = epoch_dev
                    .upgrade()
                    .map(|dev| current_health_state(Some(&dev), health_actions));
                if let Some(cur_health) = cur_health
                    && last_health.as_ref().is_some_and(|prev| prev != &cur_health)
                {
                    *last_health = Some(cur_health.clone());
                    if emit_health_frame(write_half, session, cur_health)
                        .await
                        .is_err()
                    {
                        return EpochEnd::Done; // client hung up
                    }
                }
            }
            // A prefs tick is served in place, without disturbing this device epoch's bus stream.
            NotifyLoopEvent::Prefs => {
                if serve_prefs_tick(write_half, session, backend, prefs, prefs_rx, checks_seen)
                    .await
                    .is_err()
                {
                    return EpochEnd::Done; // client hung up
                }
            }
            // Policy ticks (only armed when the `policy` bit is set): emit a fresh snapshot in
            // place, without disturbing this device epoch's bus stream.
            NotifyLoopEvent::Policy => {
                if emit_policy_frame(write_half, session).await.is_err() {
                    return EpochEnd::Done; // client hung up
                }
            }
            NotifyLoopEvent::OutgoingFiles => {
                if emit_outgoing_files_frame(write_half, session, outgoing_rx)
                    .await
                    .is_err()
                {
                    return EpochEnd::Done; // client hung up
                }
            }
            NotifyLoopEvent::ClientVersion => {
                let version = versions
                    .as_mut()
                    .and_then(|versions| versions.borrow_and_update().clone());
                *seen_version = Some(version.clone());
                if emit_client_version_frame(write_half, session, backend, version)
                    .await
                    .is_err()
                {
                    return EpochEnd::Done; // client hung up
                }
            }
            NotifyLoopEvent::EngineTick => {
                if emit_engine_frame(write_half, session, epoch_dev.upgrade())
                    .await
                    .is_err()
                {
                    return EpochEnd::Done; // client hung up
                }
            }
            // Exit-node-suggestion pushes, armed for every masked watcher (Go sends them to
            // `allClients`; the `suggested_exit_node` bit only asks for the front-load). The
            // channel fires only when a computed suggestion DIFFERS from the last published one,
            // so a stable answer never reaches here however often it is recomputed. An empty id
            // is a change too: it tells the watcher the suggestion went away.
            NotifyLoopEvent::Suggested(id) => {
                if emit_suggested_exit_node_frame(write_half, session, &id)
                    .await
                    .is_err()
                {
                    return EpochEnd::Done; // client hung up
                }
            }
        }
    }
}

/// The version a notify frame states (Go fills `Notify.Version` with `version.Long()`). The same
/// string the `version` verb answers with, so a watcher and `tnet version --daemon` agree.
const NOTIFY_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Per-connection identity for a masked watch: the two fields Go's notify path puts on frames that
/// no feed produces. `version` goes on every frame; the session id goes on the first frame only, and
/// only when the watch asked for `initial_state` (Go `WatchNotificationsAs` gates `SessionID` on
/// `NotifyInitialState`). Every frame of a masked watch goes through [`stamp`](Self::stamp), so no
/// feed can forget either field.
///
/// The id keys the connection's foreground serve — see
/// [`Request::Watch::initial_state`](crate::localapi::Request::Watch).
struct NotifySession {
    /// The session id still waiting for its first frame; `None` once sent, or if never asked for.
    pending_id: Option<String>,
    /// The session id, kept so a resumed session can send it again.
    id: Option<String>,
    /// The peers whose last WireGuard session state on this watch was not `none`.
    peer_states: std::collections::BTreeSet<String>,
    /// The watch's first frame while it is being put together. [`write_notify`] adds to it instead of
    /// writing, until [`send_front_load`] sends it.
    front_load: Option<Box<crate::localapi::NotifyView>>,
}

impl NotifySession {
    /// Mint the session for one connection. Fails only if the OS entropy source does.
    fn new(initial_state: bool) -> std::io::Result<Self> {
        let pending_id = if initial_state {
            Some(new_session_id()?)
        } else {
            None
        };
        Ok(Self {
            id: pending_id.clone(),
            pending_id,
            peer_states: std::collections::BTreeSet::new(),
            front_load: None,
        })
    }

    /// Owe the session id again: a resumed session's replayed initial frame carries it, as Go's
    /// `buildInitialNotifyLocked` sets `SessionID` on every initial notify
    /// (`ipn/ipnlocal/local.go:4109-4110,4205`). The peer states that went out before stay known: the
    /// client keeps them until it hears otherwise, so the replayed frame ends those that are over
    /// ([`send_front_load`]).
    fn replay(&mut self) {
        self.pending_id = self.id.clone();
    }

    /// Hold back what is emitted from now on, for one first frame.
    fn collect_front_load(&mut self) {
        self.front_load = Some(Box::default());
    }

    /// Whether the first frame is still being put together.
    fn is_collecting(&self) -> bool {
        self.front_load.is_some()
    }

    /// The frame that ends every WireGuard session state this watch still holds, for a device that
    /// is gone. `None` when it holds none.
    fn end_peer_states(&mut self) -> Option<crate::localapi::NotifyView> {
        if self.peer_states.is_empty() {
            return None;
        }
        let none = crate::localapi::PeerStateView {
            peer_wireguard_state: tailscale::PeerWireGuardState::None.to_string(),
            peer_wireguard_state_at: rfc3339(chrono::Utc::now()),
        };
        Some(crate::localapi::NotifyView {
            peer_state: Some(
                std::mem::take(&mut self.peer_states)
                    .into_iter()
                    .map(|id| (id, none.clone()))
                    .collect(),
            ),
            ..Default::default()
        })
    }

    /// The session id, while it has yet to go out; `None` once sent or if never asked for.
    fn pending_id(&self) -> Option<String> {
        self.pending_id.clone()
    }

    /// Fill the identity fields on a frame about to be written. A version already on the frame is
    /// kept, as Go's `sendToLocked` only fills an empty `Version`.
    fn stamp(&mut self, mut view: crate::localapi::NotifyView) -> crate::localapi::NotifyView {
        if view.version.is_none() {
            view.version = Some(NOTIFY_VERSION.to_string());
        }
        view.session_id = self.pending_id.take();
        for (id, state) in view.peer_state.iter().flatten() {
            if state.peer_wireguard_state == tailscale::PeerWireGuardState::None.to_string() {
                self.peer_states.remove(id);
            } else {
                self.peer_states.insert(id.clone());
            }
        }
        view
    }
}

/// A fresh watch session id: 16 hex characters from the OS CSPRNG, the shape of Go's
/// `rands.HexString(16)`. Random rather than a counter so an id is not reused across daemon restarts
/// either; 64 random bits makes a repeat among live watches negligible.
fn new_session_id() -> std::io::Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|e| std::io::Error::other(format!("generating a watch session id: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Outcome of one receive from the engine's IPN bus watcher.
///
/// `Ok(Some(n))` is a live notification, `Ok(None)` is ordinary bus closure (runtime shutdown or
/// source senders dropped), and `Err(message)` is queue overflow (Go
/// `ipn/ipnlocal/local.go:3960,4451-4459`).
type BusRecvResult = std::result::Result<Option<tailscale::Notify>, String>;

/// Abstraction over [`tailscale::IpnBusWatcher`] so [`stream_notify`]'s receive, initial-status
/// baseline, and lifecycle-turnover probe run the exact same code under deterministic offline
/// tests.
trait BusWatcher {
    async fn recv_bus(&mut self) -> BusRecvResult;
}

impl BusWatcher for tailscale::IpnBusWatcher {
    async fn recv_bus(&mut self) -> BusRecvResult {
        // Go ipn/ipnlocal/local.go:3960,4409-4460: overflow ends the watch with one terminal error
        // frame. `next()` collapses lag and shutdown both to `None`; `recv()` keeps them distinct.
        match self.recv().await {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.is_lagged() => Err(e.to_string()),
            Err(_) => Ok(None),
        }
    }
}

/// One event from the inner [`stream_notify`] select loop.
#[derive(Debug)]
enum NotifyLoopEvent {
    /// A live notification from the engine's IPN bus. Boxed: the engine's `Notify` is far larger
    /// than every other variant.
    Notify(Box<tailscale::Notify>),
    /// The engine's bus closed normally, or a lifecycle tick superseded this epoch without lag.
    Reattach,
    /// This watcher fell behind; the caller must drop the watcher and emit one terminal error
    /// frame.
    Lagged(String),
    /// The daemon's prefs watch ticked.
    Prefs,
    /// The daemon's policy watch ticked.
    Policy,
    /// The daemon's exit-node suggestion changed.
    Suggested(String),
    /// A Taildrop send started, moved or ended.
    OutgoingFiles,
    /// Control sent a client version.
    ClientVersion,
    /// It is time for the engine's counters.
    EngineTick,
    /// A daemon watch sender dropped (daemon shutting down).
    Shutdown,
    /// The client asked to resume this session while it was live (`resume_ipn_bus`).
    Resumed,
}

/// Non-blocking single probe of a retiring watcher during lifecycle turnover.
///
/// If a lag report is already published on `watcher`, returns `Some(message)`. A pending, closed,
/// or ordinary-data watcher returns `None` immediately so replacement is never delayed.
/// `unconstrained` prevents a cooperative budget yield from looking like a pending bus.
// Go ipn/ipnlocal/local.go:4451-4459.
async fn probe_retiring_watcher_lag<W: BusWatcher>(watcher: &mut W) -> Option<String> {
    tokio::select! {
        biased;
        outcome = tokio::task::unconstrained(watcher.recv_bus()) => outcome.err(),
        _ = std::future::ready(()) => None,
    }
}

/// Select the next event for an attached device epoch in [`stream_notify`].
///
/// Keeps fair selection for the steady-state loop. On a lifecycle tick, makes one non-blocking
/// probe of the retiring watcher so an already-published lag error is not masked by scheduler
/// choice (Go `ipn/ipnlocal/local.go:4451-4459`).
async fn next_notify_loop_event<W: BusWatcher>(
    watcher: &mut W,
    life: &mut tokio::sync::watch::Receiver<u64>,
    prefs_rx: &mut tokio::sync::watch::Receiver<PrefsTick>,
    policy_rx: &mut tokio::sync::watch::Receiver<()>,
    suggested_rx: &mut tokio::sync::watch::Receiver<String>,
    policy: bool,
) -> NotifyLoopEvent {
    tokio::select! {
        outcome = watcher.recv_bus() => {
            match outcome {
                Ok(Some(notify)) => NotifyLoopEvent::Notify(Box::new(notify)),
                Ok(None) => NotifyLoopEvent::Reattach,
                Err(message) => NotifyLoopEvent::Lagged(message),
            }
        }
        res = life.changed() => {
            if res.is_err() {
                return NotifyLoopEvent::Shutdown;
            }
            if let Some(message) = probe_retiring_watcher_lag(watcher).await {
                return NotifyLoopEvent::Lagged(message);
            }
            NotifyLoopEvent::Reattach
        }
        // Armed for every masked watcher: turning update checks on sends the version to all clients.
        res = prefs_rx.changed() => {
            if res.is_err() {
                NotifyLoopEvent::Shutdown
            } else {
                NotifyLoopEvent::Prefs
            }
        }
        res = policy_rx.changed(), if policy => {
            if res.is_err() {
                NotifyLoopEvent::Shutdown
            } else {
                NotifyLoopEvent::Policy
            }
        }
        res = suggested_rx.changed() => {
            if res.is_err() {
                NotifyLoopEvent::Shutdown
            } else {
                NotifyLoopEvent::Suggested(suggested_rx.borrow_and_update().clone())
            }
        }
    }
}

/// Emit one terminal error frame for a lagging IPN bus watcher and end the watch.
///
/// Callers must drop the watcher (and any strong device handle) before calling this so queued
/// notifications are released before awaiting the socket write. A write error means the client is
/// already gone; either way we return `Ok(())` so the connection closes and releases its stream
/// permit.
///
/// The terminal frame never hands out a session id that has not gone out yet. A watch that lags
/// before its first frame is over before it began, so its id keys nothing: a foreground `serve`
/// that took the id from this frame would submit a serve the daemon drops as soon as the connection
/// closes. Without an id, the client sees only the lag error and reports it. (In Go the initial
/// notify always goes out before the watch loop can see the lag, `ipn/ipnlocal/local.go:4034-4038`,
/// so a Go client never receives an id on the terminal frame either.)
// Go ipn/ipnlocal/local.go:4451-4459; ipn/localapi/localapi.go:915-928.
async fn finish_lagged(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    message: String,
) -> Result<()> {
    session.pending_id = None;
    session.front_load = None;
    let _ = write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            error: Some(message),
            ..Default::default()
        },
    )
    .await;
    Ok(())
}

/// Write one `suspended: true` frame when a `suspend_when_behind` watcher falls behind
/// (Go `ipn/ipnlocal/local.go:4462-4475`). Returns `Err` if the client hung up.
async fn finish_suspended(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
) -> Result<()> {
    // The resumed session starts over with a new first frame.
    session.front_load = None;
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            suspended: true,
            ..Default::default()
        },
    )
    .await
}

/// Write one notify frame, stamped with the session's identity fields, or add it to the first frame
/// while that is being put together. Returns `Err` if the client hung up.
async fn write_notify(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    view: crate::localapi::NotifyView,
) -> Result<()> {
    if let Some(front_load) = session.front_load.as_mut() {
        front_load.merge(view);
        return Ok(());
    }
    write_response(write_half, &Response::Notify(session.stamp(view))).await
}

/// Send the first frame of a watch, with the prefs, the policy and the known client version (`version`,
/// settled here) when it asked for them. A no-op once it went out. A frame with nothing on it but the
/// daemon's version goes out only for a watch with one of Go's `initialBits` (`initial`). Returns
/// `Err` if the client hung up.
async fn send_front_load(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    prefs: bool,
    policy: bool,
    initial: bool,
    version: &mut bool,
) -> Result<()> {
    if !session.is_collecting() {
        return Ok(());
    }
    if std::mem::take(version) {
        let known = backend.lock().await.last_client_version();
        emit_client_version_frame(write_half, session, backend, known).await?;
    }
    if prefs {
        emit_prefs_frame(write_half, session, backend).await?;
    }
    if policy {
        emit_policy_frame(write_half, session).await?;
    }
    let mut view = *session.front_load.take().unwrap_or_default();
    // A resumed watch can hold peer states that the new first frame does not name: those are over.
    if let Some(mut states) = session.end_peer_states().and_then(|gone| gone.peer_state) {
        states.extend(view.peer_state.take().into_iter().flatten());
        view.peer_state = Some(states);
    }
    if !initial && view == crate::localapi::NotifyView::default() {
        return Ok(());
    }
    write_notify(write_half, session, view).await
}

/// Serve a change of the prefs: the known client version when update checks were turned on, to every
/// client, then the prefs to a watch that asked for them (Go `ipn/ipnlocal/local.go:5956-5962`).
/// Returns `Err` if the client hung up.
async fn serve_prefs_tick(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    prefs: bool,
    prefs_rx: &mut tokio::sync::watch::Receiver<PrefsTick>,
    checks_seen: &mut u64,
) -> Result<()> {
    // The prefs change under the backend lock, so what is read under one lock belongs together: no
    // prefs go out that already have the checks on, ahead of the version.
    let (version, view) = {
        let be = backend.lock().await;
        let turned_on = prefs_rx.borrow_and_update().checks_turned_on();
        let again = std::mem::replace(checks_seen, turned_on) != turned_on;
        let view = be.prefs_view();
        let send = again && view.update_check;
        (send.then(|| be.last_client_version()).flatten(), view)
    };
    if version.is_some() {
        let frame = crate::localapi::NotifyView {
            client_version: version.map(Box::new),
            ..Default::default()
        };
        write_notify(write_half, session, frame).await?;
    }
    if prefs {
        let frame = crate::localapi::NotifyView {
            prefs: Some(Box::new(view)),
            ..Default::default()
        };
        write_notify(write_half, session, frame).await?;
    }
    Ok(())
}

/// Apply Go's `NotifyHealthActions` rule (`ipn/ipnlocal/local.go:3974-3978,4217-4237`):
/// when `include_actions` is false, append each warning's `PrimaryAction` label and URL to its
/// text (`"<text> <label>: <url>"`) and clear `primary_action`.
fn apply_health_actions(
    mut state: tailscale::HealthState,
    include_actions: bool,
) -> tailscale::HealthState {
    if include_actions || state.warnings.is_empty() {
        return state;
    }
    for warning in state.warnings.values_mut() {
        if let Some(action) = warning.primary_action.take() {
            warning.text = format!("{} {}: {}", warning.text, action.label, action.url);
        }
    }
    state
}

/// The engine's warnings as a watch reports them: without those that are not about this daemon, which
/// `status` leaves out as well ([`crate::ipn::concerns_this_daemon`]), and with Go's
/// `NotifyHealthActions` transformation.
fn reported_health(
    mut state: tailscale::HealthState,
    include_actions: bool,
) -> tailscale::HealthState {
    state
        .warnings
        .retain(|code, _| crate::ipn::concerns_this_daemon(code));
    apply_health_actions(state, include_actions)
}

/// Snapshot the engine's current structured [`tailscale::HealthState`] (non-blocking; empty when
/// no device is attached) as [`reported_health`] shows it.
fn current_health_state(
    dev: Option<&tailscale::Device>,
    include_actions: bool,
) -> tailscale::HealthState {
    let state = dev.map(tailscale::Device::health_state).unwrap_or_default();
    reported_health(state, include_actions)
}

/// Emit one structured `NotifyView::health` frame (Go `Notify.Health`, `ipn/backend.go:512-515`).
async fn emit_health_frame(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    health: tailscale::HealthState,
) -> Result<()> {
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            health: Some(health),
            ..Default::default()
        },
    )
    .await
}

/// Emit one `Response::Notify { prefs: Some(current prefs) }` frame (the daemon-built prefs feed).
/// A brief await-free lock reads the projection; returns `Err` if the client hung up (so the caller
/// returns `Ok(())` and ends the stream). Shared by the front-load + both prefs select arms.
async fn emit_prefs_frame(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
) -> Result<()> {
    let view = { backend.lock().await.prefs_view() };
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            prefs: Some(Box::new(view)),
            ..Default::default()
        },
    )
    .await
}

/// Emit one `Response::Notify { policy: Some(effective snapshot) }` frame (the daemon-built policy
/// feed; Go's `sysPolicyChangedForSession`, which fetches a fresh snapshot and sends it to the one
/// session whose watch asked for it).
///
/// Takes no backend: policy resolution reads the process-global registry, not backend/engine state,
/// so this never touches the lock — and a `syspolicy reload` therefore cannot be head-of-line blocked
/// by a slow `up`. Returns `Err` if the client hung up (so the caller returns `Ok(())` and ends the
/// stream). Shared by the front-load + both policy select arms.
async fn emit_policy_frame(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
) -> Result<()> {
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            policy: Some(Backend::policy_snapshot()),
            ..Default::default()
        },
    )
    .await
}

/// Emit one `Response::Notify { suggested_exit_node: Some(id) }` frame (the daemon-built exit-node
/// suggestion feed; Go's `b.sendToLocked(ipn.Notify{SuggestedExitNode: &res.ID}, allClients)`).
///
/// Carries the bare stable node id, as Go does — the human-facing name belongs to the `exit-node
/// suggest` reply. An empty `id` is sent as `""`, Go's cleared suggestion. Takes no backend: the id
/// has already been read by the caller, so this never touches the lock. Like every other feed it
/// goes out through [`write_notify`], so it carries the version, and the session id when it is the
/// watch's first frame (the front-load can be). Returns `Err` if the client hung up (so the caller
/// returns `Ok(())` and ends the stream). Shared by the front-load + both suggestion select arms.
async fn emit_suggested_exit_node_frame(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    id: &str,
) -> Result<()> {
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            suggested_exit_node: Some(id.to_string()),
            ..Default::default()
        },
    )
    .await
}

/// Emit one `Response::Notify { outgoing_files }` frame with the list as it is now.
async fn emit_outgoing_files_frame(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    outgoing_rx: &mut tokio::sync::watch::Receiver<Vec<crate::localapi::OutgoingFileView>>,
) -> Result<()> {
    let files = outgoing_rx.borrow_and_update().clone();
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            outgoing_files: Some(files),
            ..Default::default()
        },
    )
    .await
}

/// Emit one `Response::Notify { client_version }` frame, if there is a version and the update-check
/// pref is on (Go `ipn/ipnlocal/local.go:4134-4138,4745-4748`).
async fn emit_client_version_frame(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    version: Option<tailscale::ClientVersion>,
) -> Result<()> {
    if version.is_none() || !backend.lock().await.prefs_view().update_check {
        return Ok(());
    }
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            client_version: version.map(Box::new),
            ..Default::default()
        },
    )
    .await
}

/// Emit one `Response::Notify { engine }` frame: the counters of `dev`, or zeros without a device.
/// Nothing goes out when the engine does not answer, as in Go (`ipn/ipnlocal/local.go:3105-3109`).
async fn emit_engine_frame(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    dev: Option<Arc<tailscale::Device>>,
) -> Result<()> {
    let view = match dev {
        None => crate::localapi::EngineStatusView::default(),
        Some(dev) => {
            let status = released_after(dev, async |dev| {
                tokio::time::timeout(ENGINE_UPDATES_EVERY, dev.engine_status()).await
            });
            match status.await.1 {
                Ok(Ok(status)) => engine_status_view(status),
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "no engine status for the watch");
                    return Ok(());
                }
                Err(_) => {
                    tracing::debug!("the engine status for the watch took too long");
                    return Ok(());
                }
            }
        }
    };
    write_notify(
        write_half,
        session,
        crate::localapi::NotifyView {
            engine: Some(Box::new(view)),
            ..Default::default()
        },
    )
    .await
}

/// Go `ipn.EngineStatus` on this wire (`ipn/ipnlocal/local.go:5121-5150`).
fn engine_status_view(status: tailscale::EngineStatus) -> crate::localapi::EngineStatusView {
    crate::localapi::EngineStatusView {
        r_bytes: status.rx_bytes,
        w_bytes: status.tx_bytes,
        num_live: status.live_peers.len(),
        live_derps: status.live_derps,
        live_peers: status
            .live_peers
            .into_iter()
            .map(|(key, peer)| {
                let node_key = key.to_string();
                let view = crate::localapi::PeerStatusLiteView {
                    node_key: node_key.clone(),
                    tx_bytes: peer.tx_bytes,
                    rx_bytes: peer.rx_bytes,
                    last_handshake: peer.last_handshake.map(rfc3339).unwrap_or_default(),
                };
                (node_key, view)
            })
            .collect(),
    }
}

/// RFC 3339 in UTC with a `Z`, as Go prints a `time.Time` in JSON.
fn rfc3339(at: chrono::DateTime<chrono::Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

/// Run `f` on the device, then give the handle back before returning: only a `Weak` survives, and `T`
/// must not borrow from the device. A caller about to wait on the backend lock, or to park for the
/// life of a connection, calls this first so it never keeps a stopped engine in memory across the
/// wait.
async fn released_after<D, T>(
    dev: Arc<D>,
    f: impl AsyncFnOnce(&D) -> T,
) -> (std::sync::Weak<D>, T) {
    let out = f(&dev).await;
    let weak = Arc::downgrade(&dev);
    drop(dev);
    (weak, out)
}

/// The `suggested_exit_node` front-load: publish the answer this device's computation gave (see
/// [`Backend::front_load_suggested_exit_node`]), then send this client that answer through
/// [`emit_suggestion_front_load`] — nothing when it was not computed. Publishing takes the backend
/// lock, so the caller computes first and releases its device handle before calling this.
/// Returns `Err` if the client hung up.
async fn emit_suggested_exit_node_front_load(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    suggestion: Option<ipn::FrontLoadedSuggestion>,
    suggested_rx: &mut tokio::sync::watch::Receiver<String>,
) -> Result<()> {
    let Some(suggestion) = suggestion else {
        return Ok(()); // not computed: Go's error arm, no field
    };
    // `None` when a policy reload superseded it: its recompute publishes the current answer.
    let Some(response) = backend
        .lock()
        .await
        .publish_front_loaded_suggestion(suggestion)
    else {
        return Ok(());
    };
    emit_suggestion_front_load(write_half, session, &response, suggested_rx).await
}

/// Send the `suggested_exit_node` front-load for a suggestion this watch just computed: the answer's
/// own id ([`ipn::suggested_exit_node_id`]), `""` when no candidate is eligible, and nothing when
/// the engine failed (Go's error arm, which also leaves the channel alone). Returns `Err` if the
/// client hung up. Split from the computation so it can be driven without a live device.
///
/// The computation also publishes to every watcher when the answer moved, this one included. Go
/// builds its initial notify and registers the new session under one lock, so that session never
/// receives the push as well, and no other push can land in between. Here the computation runs
/// off-lock and the recompute task can publish a newer pick behind it. So the channel is read and
/// marked seen in ONE step (`borrow_and_update`): the computation's own push does not come round
/// again, and whatever the cell held at that instant is in hand. If that is not the id just sent,
/// something published in between, and it goes out as a second frame. The watcher ends up holding
/// what the cell holds, as a Go watcher would after the later push.
///
/// A separate `borrow` and `mark_unchanged` would not do: a pick published between the two is
/// marked seen without ever being read, and the watcher keeps the older id until the next change.
async fn emit_suggestion_front_load(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    response: &Response,
    suggested_rx: &mut tokio::sync::watch::Receiver<String>,
) -> Result<()> {
    let Some(id) = ipn::suggested_exit_node_id(response) else {
        return Ok(()); // the engine failed: Go's error arm, no field
    };
    let current = suggested_rx.borrow_and_update().clone();
    emit_suggested_exit_node_frame(write_half, session, id).await?;
    if current != id {
        emit_suggested_exit_node_frame(write_half, session, &current).await?;
    }
    Ok(())
}

/// Emit the status snapshot for a watch that set `initial_status`.
///
/// The snapshot is taken HERE, after the caller has received `engine_initial` from the bus, never
/// before it: that is what makes a transition landing after it streamed rather than lost. It goes out
/// on the same frame as `engine_initial` (the requested part of the engine's own front-load, if any).
/// `status()` bounds
/// its engine query, so the backend lock is held briefly, as for a one-shot `status`. Returns `Err`
/// if the client hung up.
async fn emit_initial_status(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    engine_initial: Option<crate::localapi::NotifyView>,
    include_peers: bool,
) -> Result<()> {
    let report = { backend.lock().await.status_with_peers(include_peers).await };
    write_notify(
        write_half,
        session,
        with_initial_status(engine_initial, report),
    )
    .await
}

/// The session's first frame for an `initial_status` watch: the requested part of the engine's
/// initial frame, if any, with the status snapshot on it.
fn with_initial_status(
    engine_initial: Option<crate::localapi::NotifyView>,
    report: crate::localapi::StatusReport,
) -> crate::localapi::NotifyView {
    crate::localapi::NotifyView {
        initial_status: Some(Box::new(report)),
        ..engine_initial.unwrap_or_default()
    }
}

/// Strip from the engine's initial frame the front-loads this client did not ask for.
///
/// While its first frame is owed something from the engine, `stream_notify` widens the engine mask to
/// `INITIAL_STATE | INITIAL_NETMAP` so it can tell when the bus has read the engine. A watcher that
/// did not set those bits must still not be sent those snapshots. `browse_to_url` goes with `state`:
/// in the initial frame the engine derives it from `NeedsLogin`, and only under `INITIAL_STATE`.
fn retain_requested_initial(
    mut notify: tailscale::Notify,
    initial_state: bool,
    initial_netmap: bool,
) -> tailscale::Notify {
    if !initial_state {
        notify.state = None;
        notify.browse_to_url = None;
    }
    if !initial_netmap {
        notify.net_map = None;
    }
    notify
}

/// Translate the engine-backed `Request::Watch` mask bits into [`tailscale::NotifyWatchOpt`]
/// (Go `ipn/backend.go:82-228`). `suspend_when_behind` is handled at the daemon layer so lag
/// drops the engine watcher and replays both daemon and engine front-loads on `resume_ipn_bus`.
fn engine_watch_mask(
    initial_state: bool,
    initial_netmap: bool,
    peer_changes: bool,
    peer_patches: bool,
) -> tailscale::NotifyWatchOpt {
    use tailscale::NotifyWatchOpt;
    let mut mask = NotifyWatchOpt::empty();
    if initial_state {
        mask = mask | NotifyWatchOpt::INITIAL_STATE;
    }
    if initial_netmap {
        mask = mask | NotifyWatchOpt::INITIAL_NETMAP;
    }
    if peer_changes {
        // Go ipn/backend.go:123-142 (`NotifyPeerChanges`, 1 << 12).
        mask = mask | NotifyWatchOpt::PEER_CHANGES;
    }
    if peer_patches {
        // Go ipn/backend.go:165-178 (`NotifyPeerPatches`, 1 << 15).
        mask = mask | NotifyWatchOpt::PEER_PATCHES;
    }
    mask
}

/// Project one engine [`PeerPatch`](tailscale::PeerPatch) into the LocalAPI [`PeerPatchView`]
/// wire shape (Go `tailcfg.PeerChange`, `ipn/backend.go:402-420`).
fn peer_patch_view_from_engine(patch: tailscale::PeerPatch) -> crate::localapi::PeerPatchView {
    peer_patch_view_from_fields(patch.stable_id.0, patch.online, patch.last_seen)
}

/// Pure helper for [`peer_patch_view_from_engine`], split out so unit tests can cover all three
/// tri-state cases without constructing the `#[non_exhaustive]` engine struct.
fn peer_patch_view_from_fields(
    stable_id: String,
    online: Option<Option<bool>>,
    last_seen: Option<Option<chrono::DateTime<chrono::Utc>>>,
) -> crate::localapi::PeerPatchView {
    crate::localapi::PeerPatchView {
        stable_id,
        online,
        last_seen: last_seen.map(|opt| opt.map(|t| t.to_rfc3339())),
    }
}

/// A node that waits for a new login while its tunnel works stays `Running` in Go, which then sends
/// only the URL (`ipn/ipnlocal/local.go:7251-7332`). The engine names the URL as a state of its own.
pub(crate) async fn keep_running_while_logging_in(
    notify: &mut tailscale::Notify,
    dev: &tailscale::Device,
) {
    if matches!(notify.state, Some(tailscale::DeviceState::NeedsLogin(_)))
        && ipn::works_while_logging_in(dev).await
    {
        notify.state = Some(tailscale::DeviceState::Running);
    }
}

/// Project one engine [`Notify`](tailscale::Notify) into the LocalAPI [`NotifyView`] wire shape,
/// returning `None` for the (engine-impossible) all-empty notification so the caller can skip it.
///
/// Engine fields map straight across: `state` is run through [`ipn::notify_state_from_device`] to
/// reuse `status()`'s exact state-name + terminal-`error` mapping; `net_map` and `peers_changed`
/// reuse [`ipn::peer_report_from_status_node`] so the watch feed and a one-shot `status` describe
/// peers identically; `peers_removed` maps each `StableNodeId` to its string ID;
/// `peer_changed_patch` maps each narrow [`tailscale::PeerPatch`] via
/// [`peer_patch_view_from_engine`]; `browse_to_url` is rendered with `to_string()`.
///
/// `self_change` prefers `notify.self_change` directly from the engine (Go `Notify.SelfChange`,
/// `ipn/backend.go:378`, delivered even for peer-delta watchers that get no `net_map` tick) and
/// falls back to the caller-fetched `self_change` on legacy `net_map` ticks.
fn project_notify(
    notify: tailscale::Notify,
    self_change: Option<crate::localapi::SelfReport>,
) -> Option<crate::localapi::NotifyView> {
    let (state, error) = match notify.state {
        Some(ds) => {
            let (state, error) = ipn::notify_state_from_device(ds);
            (Some(state), error)
        }
        None => (None, None),
    };
    let net_map = notify.net_map.map(|nodes| {
        nodes
            .into_iter()
            .map(ipn::peer_report_from_status_node)
            .collect()
    });
    let browse_to_url = notify.browse_to_url.map(|u| u.to_string());
    let self_change = notify
        .self_change
        .as_ref()
        .map(ipn::self_report_from_node)
        .or_else(|| net_map.as_ref().and(self_change));
    let peers_changed = notify.peers_changed.map(|nodes| {
        nodes
            .into_iter()
            .map(ipn::peer_report_from_status_node)
            .collect()
    });
    let peers_removed = notify
        .peers_removed
        .map(|ids| ids.into_iter().map(|id| id.0).collect());
    let peer_changed_patch = notify.peer_changed_patch.map(|patches| {
        patches
            .into_iter()
            .map(peer_patch_view_from_engine)
            .collect()
    });
    let peer_state = notify.peer_state.map(|states| {
        states
            .into_iter()
            .map(|(id, peer)| {
                let view = crate::localapi::PeerStateView {
                    peer_wireguard_state: peer.state.to_string(),
                    peer_wireguard_state_at: rfc3339(peer.at),
                };
                (id.0, view)
            })
            .collect()
    });

    let view = crate::localapi::NotifyView {
        // The identity fields are not engine fields either: `NotifySession::stamp` sets them on the
        // way out, so every frame gets them from one place whichever feed produced it.
        version: None,
        session_id: None,
        state,
        suspended: notify.suspended,
        error,
        browse_to_url,
        net_map,
        self_change,
        // `prefs`, `policy`, `suggested_exit_node`, `initial_status` and `outgoing_files` are the
        // daemon-built fields, never sourced from an engine `Notify` — `project_notify` only maps
        // engine fields, so all five are always `None` here (each has its own `emit_*` function).
        prefs: None,
        policy: None,
        suggested_exit_node: None,
        initial_status: None,
        peers_changed,
        peers_removed,
        peer_changed_patch,
        health: None,
        outgoing_files: None,
        engine: None,
        client_version: None,
        peer_state,
    };
    // The engine never emits an all-`None` Notify, but guard the projection anyway: a frame with no
    // populated field carries nothing for a consumer to apply.
    if !view.suspended
        && view.state.is_none()
        && view.error.is_none()
        && view.browse_to_url.is_none()
        && view.net_map.is_none()
        && view.self_change.is_none()
        && view.peers_changed.is_none()
        && view.peers_removed.is_none()
        && view.peer_changed_patch.is_none()
        && view.peer_state.is_none()
    {
        return None;
    }
    Some(view)
}

/// `debug capture PATH`: the caller-uid rule for a path the daemon opens, then a running engine, then
/// [`Backend::debug_capture`]. `None` means that the client hung up, which ended the capture.
async fn capture_to_path(
    path: &str,
    seconds: Option<u64>,
    peer_uid: Option<u32>,
    dev: Option<Arc<tailscale::Device>>,
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
) -> Option<Response> {
    if let Err(message) =
        crate::ipn::check_path_caller(peer_uid, auth::current_euid(), "debug capture")
    {
        tracing::warn!(
            peer_uid = ?peer_uid,
            "denied LocalAPI debug capture: cross-uid daemon path access"
        );
        return Some(Response::Error { message });
    }
    let Some(dev) = dev else {
        return Some(Response::Error {
            message: "node is not up".into(),
        });
    };
    // Default the window to 10s when the client omits it (matches the CLI default).
    let seconds = seconds.unwrap_or(10);
    // Audit the GRANT of a sensitive op (installing a dataplane packet tap).
    tracing::info!(peer_uid = ?peer_uid, path = %path, seconds, "debug capture started");
    Backend::debug_capture(dev, path, seconds, client_hung_up(reader)).await
}

/// Tap the dataplane and stream the pcap to the client (Go `serveLocalAPIDebugCapture`,
/// `feature/capture/capture.go:29-58`). `Ok(true)` means the connection was taken over; `Ok(false)`
/// that only an error line was written, so the request loop goes on.
///
/// The engine has one capture hook, so a newer capture ends this one. Go shares one sink among its
/// clients, and any of them leaving ends them all.
async fn stream_debug_capture(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    dev: Arc<tailscale::Device>,
) -> Result<bool> {
    // The stream can run for hours: the tap does not keep a stopped device in memory.
    let tap = match crate::capture::Tap::start(dev).await {
        Ok(tap) => tap,
        Err(e) => {
            write_response(
                write_half,
                &Response::Error {
                    message: format!("failed to start capture: {e:?}"),
                },
            )
            .await?;
            return Ok(false);
        }
    };
    let acked = write_response(
        write_half,
        &Response::Ok {
            message: "capturing".into(),
        },
    )
    .await;
    stream_tap(tap, acked, reader, write_half).await?;
    Ok(true)
}

/// Send a running capture to the client that was `acked`. If that failed, only stop the capture: the
/// client cannot read a stream that follows half an answer.
async fn stream_tap(
    tap: crate::capture::Tap,
    acked: Result<()>,
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
) -> Result<()> {
    let mut nowhere = tokio::io::sink();
    if let Err(e) = acked {
        let at_once = std::future::ready(());
        tap.run(&mut nowhere, WRITE_TIMEOUT, at_once).await;
        return Err(e);
    }
    // From here the client sends nothing but its end of file.
    let hung_up = async {
        let _ = tokio::io::copy(reader, &mut nowhere).await;
    };
    let ended = tap.run(write_half, WRITE_TIMEOUT, hung_up).await;
    if ended.dropped > 0 {
        tracing::warn!(
            dropped = ended.dropped,
            "debug capture: the client was too slow; some packets are missing from its stream"
        );
    }
    if ended.until.is_none() {
        ended.sent?;
    }
    Ok(())
}

/// Connect to `host:port` over the tailnet and, on success, splice the LocalAPI connection to the
/// overlay TCP stream bidirectionally (the `tnet nc` path). Returns `Ok(true)` if it hijacked the
/// connection (spliced until EOF — the caller must stop serving this peer), or `Ok(false)` if it only
/// wrote an error line because the connect could not be established (the caller keeps the request
/// loop alive).
///
/// `dev` is the device handle the caller took together with the grant (see [`grant_stream`]);
/// `None` means no node is up. The connect runs off the backend lock, so a long-lived `nc` never
/// holds the lock. After the one-line `Ok` ack, the daemon
/// copies in both directions concurrently: `reader` (which carries any bytes the client already sent
/// after the request line) → the overlay stream, and the overlay stream → `write_half`. When either
/// direction hits EOF the splice ends and the connection closes.
async fn stream_nc(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    dev: Option<Arc<tailscale::Device>>,
    host: &str,
    port: u16,
) -> Result<bool> {
    let Some(dev) = dev else {
        write_response(
            write_half,
            &Response::Error {
                message: "node is not up".into(),
            },
        )
        .await?;
        return Ok(false);
    };
    // Resolve + connect over the overlay. `connect_by_name` resolves the host against the netmap (a
    // MagicDNS name → the peer's tailnet IP); it resolves by NAME and only ever reaches tailnet nodes
    // (no host-network egress). Bounded by NC_CONNECT_TIMEOUT so an nc to a black-holed tailnet
    // address can't park this task (holding a stream permit) for the netstack's full dead-connection
    // window — mirroring the proxies' HANDSHAKE_TIMEOUT.
    // The handle goes back as soon as the connect returns: the splice below can run for hours, and
    // holding the device through it would keep a stopped engine in memory.
    let (_, connected) = released_after(dev, async |d| {
        tokio::time::timeout(NC_CONNECT_TIMEOUT, d.connect_by_name(host, port)).await
    })
    .await;
    let tcp = match connected {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            write_response(
                write_half,
                &Response::Error {
                    message: format!("nc: connect to {host}:{port} failed: {e}"),
                },
            )
            .await?;
            return Ok(false);
        }
        Err(_) => {
            write_response(
                write_half,
                &Response::Error {
                    message: format!(
                        "nc: connect to {host}:{port} timed out after {NC_CONNECT_TIMEOUT:?}"
                    ),
                },
            )
            .await?;
            return Ok(false);
        }
    };
    // Ack so the client knows the connection is live and can switch to raw piping.
    write_response(
        write_half,
        &Response::Ok {
            message: format!("connected to {host}:{port}"),
        },
    )
    .await?;

    // Splice: client→peer reads from `reader` (so any bytes buffered after the request line are not
    // lost) and writes to the overlay; peer→client reads the overlay and writes to `write_half`.
    let (mut tcp_r, mut tcp_w) = tokio::io::split(tcp);
    let client_to_peer = async {
        let r = tokio::io::copy(reader, &mut tcp_w).await;
        // Half-close the overlay write side on client EOF so the peer sees the end of input.
        let _ = tcp_w.shutdown().await;
        r
    };
    let peer_to_client = async {
        let r = tokio::io::copy(&mut tcp_r, write_half).await;
        let _ = write_half.shutdown().await;
        r
    };
    // Run both directions until each completes (or one errors). Either EOF naturally ends its copy;
    // we join so the connection lives as long as either direction is still flowing.
    let (_c2p, _p2c) = tokio::join!(client_to_peer, peer_to_client);
    Ok(true)
}

/// Stream a `debug portmap` run over this connection (the daemon half of Go's `serveDebugPortmap`).
///
/// The port-mapping client narrates itself through a synchronous log sink, while the socket write is
/// async, so the two are joined by an unbounded channel: the sink pushes a line, and
/// [`pump_debug_portmap`] forwards it as one [`Response::PortmapLog`] frame and flushes. When the
/// run ends it drops its sender, the channel closes, and the pump returns — which closes the
/// connection, exactly the EOF the CLI stops reading on.
///
/// A `--type` the run refuses (Go's 400 `unknown portmap debug type`) is reported as a single
/// [`Response::Error`] frame instead, before any log line, so the CLI can exit non-zero.
async fn stream_debug_portmap(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    req: Request,
) -> Result<()> {
    let Request::DebugPortmap {
        duration_ms,
        ty,
        gateway_and_self,
        log_http,
    } = req
    else {
        // Unreachable: the caller matched this variant to get here.
        return Ok(());
    };
    let opts = crate::portmap::DebugPortmapOpts {
        duration: std::time::Duration::from_millis(duration_ms),
        ty,
        gateway_and_self,
        log_http,
    };

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let logf: crate::portmap::LogSink = Arc::new(move |line: &str| {
        // A send failure means the reader is gone (client disconnected); the pump cancels the run
        // on its way out, so dropping the line is the whole response.
        let _ = tx.send(line.to_string());
    });

    // Run the diagnostic on its own task so log lines are forwarded to the socket WHILE it runs
    // rather than after it finishes (the operator is watching a live probe).
    let run = tokio::spawn(async move { crate::portmap::debug_portmap(logf, &opts).await });

    pump_debug_portmap(write_half, &mut rx, run).await
}

/// Forward one `debug portmap` run's log lines to the client until the run ends, then report its
/// verdict. The streaming half of [`stream_debug_portmap`], split out so the cancellation contract
/// below can be exercised with a task that would otherwise outlive the connection.
///
/// **The run is cancelled when this returns**, however it returns. Dropping a `JoinHandle` only
/// *detaches* the task — it keeps running to completion with nothing left to read it — so without
/// the guard a client that hangs up mid-run (every `write_response` below then fails with EPIPE,
/// and `?` returns) would leave the probe holding its UDP socket and re-trying mappings for the
/// whole client-chosen `--duration`, which has no upper bound. Go has this for free: its handler
/// derives the run's context from the HTTP request, so a disconnect cancels the run and the
/// handler's defers close the portmapper (`feature/debugportmapper/debugportmapper.go`,
/// `serveDebugPortmap`). The abort guard is that context, and
/// [`crate::portmap::debug_portmap`]'s own close-on-drop guard is those defers.
async fn pump_debug_portmap(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    mut run: tokio::task::JoinHandle<Result<(), String>>,
) -> Result<()> {
    /// Cancels the run it names when it goes out of scope, including on the `?` early returns
    /// below. Aborting an already-finished task is a no-op, so the normal path pays nothing.
    struct CancelOnDrop(tokio::task::AbortHandle);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _cancel = CancelOnDrop(run.abort_handle());

    // Stop on whichever comes first: the sink closing, or the run returning. Both are needed. The
    // run's own deadline is the operator's bound, but a background mapping attempt it kicked off can
    // briefly outlive it while still holding a clone of the sink — so waiting for the channel alone
    // could hold the connection open past the requested duration.
    let outcome = loop {
        tokio::select! {
            biased;
            line = rx.recv() => match line {
                Some(line) => write_response(write_half, &Response::PortmapLog { line }).await?,
                None => break run.await,
            },
            finished = &mut run => {
                // Flush whatever the run queued before it returned, then stop.
                while let Ok(line) = rx.try_recv() {
                    write_response(write_half, &Response::PortmapLog { line }).await?;
                }
                break finished;
            }
        }
    };

    // The run is done: report its verdict. A refused `--type` is the only error it returns, and it
    // produced no log lines, so that frame is the whole reply.
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(message)) => write_response(write_half, &Response::Error { message }).await?,
        Err(e) => {
            write_response(
                write_half,
                &Response::Error {
                    message: format!("debug portmap run failed: {e}"),
                },
            )
            .await?
        }
    }
    Ok(())
}

/// Serialize one [`Response`] as a single newline-terminated JSON line and flush it.
async fn write_response(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    response: &Response,
) -> Result<()> {
    let mut bytes = serde_json::to_vec(response).expect("response serialize");
    bytes.push(b'\n');
    // Bound the write+flush: a client that stopped reading fills the socket send buffer and would
    // otherwise park this task forever (pinning a connection/stream permit — the write-side slowloris).
    // On timeout, surface it as a connection error so the caller drops the connection + releases the
    // permit. A healthy local CLI drains well within WRITE_TIMEOUT.
    tokio::time::timeout(WRITE_TIMEOUT, async {
        write_half.write_all(&bytes).await?;
        write_half.flush().await
    })
    .await
    .map_err(|_| {
        anyhow::anyhow!("LocalAPI write timed out after {WRITE_TIMEOUT:?} (slow/stalled client)")
    })??;
    Ok(())
}

/// Outcome of [`read_capped_line`].
enum LineResult {
    /// A full line (without its trailing `\n`) is now in the output buffer.
    Line,
    /// Clean end of stream with no further data.
    Eof,
    /// The line exceeded [`MAX_LINE_BYTES`] before a newline arrived.
    TooLong,
}

/// Read one newline-delimited line into `out`, capped at [`MAX_LINE_BYTES`].
///
/// The bounded analogue of `AsyncBufReadExt::lines()`: `lines()`/`read_until` grow without bound on
/// a connection that never sends a newline, which a single client could use to OOM the daemon. We
/// instead scan the `BufReader`'s buffered chunks for `\n`, copying into `out` and bailing with
/// [`LineResult::TooLong`] the moment the accumulated line would exceed the cap. The trailing `\n`
/// is consumed but not stored. `out` is cleared on entry.
async fn read_capped_line(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    out: &mut Vec<u8>,
) -> Result<LineResult> {
    out.clear();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            // EOF. A partial (newline-less) line at EOF is treated as no line: the peer closed
            // without completing a request, so there is nothing well-formed to dispatch.
            return Ok(LineResult::Eof);
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            // Strict `>`: a line of exactly MAX_LINE_BYTES is allowed — the cap is inclusive.
            if out.len() + pos > MAX_LINE_BYTES {
                // The line (excluding the newline) is over the cap. Don't consume — the caller is
                // closing the connection anyway, and not consuming keeps this simple.
                return Ok(LineResult::TooLong);
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1); // drop the line and its '\n'
            return Ok(LineResult::Line);
        }
        // No newline in this chunk: would appending it exceed the cap?
        // Strict `>` for the same reason as above: MAX_LINE_BYTES bytes exactly is still in-bounds.
        if out.len() + buf.len() > MAX_LINE_BYTES {
            return Ok(LineResult::TooLong);
        }
        let n = buf.len();
        out.extend_from_slice(buf);
        reader.consume(n);
    }
}

#[cfg(test)]
async fn dispatch(
    req: Request,
    access: Access,
    peer_uid: Option<u32>,
    backend: &Arc<Mutex<Backend>>,
) -> Response {
    dispatch_with_operator_match(req, access, peer_uid, false, backend).await
}

async fn dispatch_with_operator_match(
    req: Request,
    access: Access,
    peer_uid: Option<u32>,
    matched_operator: bool,
    backend: &Arc<Mutex<Backend>>,
) -> Response {
    // Authorization gate: writes require root or the daemon's owner. Reads (`status`) are never
    // gated. Checked before taking the backend lock so a denied caller never touches lifecycle
    // state. The caller gets Go's per-endpoint 403 text; the remedy goes to the log.
    if auth::authorize(&req, access).is_err() {
        tracing::warn!(
            peer_uid = ?peer_uid,
            "denied LocalAPI write: caller lacks write permission (requires root or the same user that owns the daemon)"
        );
        return Response::Error {
            message: auth::denied_message(&req).into(),
        };
    }

    match req {
        // `status` and `down` are fast under the lock, so take it directly.
        Request::Status { peers } => {
            let be = backend.lock().await;
            Response::Status(be.status_with_peers(peers).await)
        }
        // `Watch` (either path — bare status-stream or masked notify-stream) is intercepted in
        // `handle_conn` (it takes over the connection to stream) and never reaches `dispatch`; this
        // arm exists only for match exhaustiveness.
        Request::Watch { .. } => Response::Error {
            message: "internal error: watch must be handled by the connection loop".into(),
        },
        // Resume a suspended IPN-bus watch session (Go `serveResumeIPNBus`,
        // `ipn/localapi/localapi.go:931-947`, `ipn/ipnlocal/local.go:4183-4210`).
        Request::ResumeIpnBus { session } => {
            let be = backend.lock().await;
            match be.resume_watch_session(&session) {
                Ok(()) => Response::Ok {
                    message: "resumed".into(),
                },
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            }
        }
        // `nc` is intercepted in `handle_conn` (it hijacks the connection to splice) and never reaches
        // `dispatch`; this arm exists only for match exhaustiveness.
        Request::Nc { .. } => Response::Error {
            message: "internal error: nc must be handled by the connection splicer".into(),
        },
        // `debug capture` is intercepted in `handle_conn` (it ends when the client leaves) and never
        // reaches `dispatch`; this arm exists only for match exhaustiveness.
        Request::DebugCapture { .. } | Request::DebugCaptureStream => Response::Error {
            message: "internal error: debug capture must be handled by the connection loop".into(),
        },
        // `debug portmap` is intercepted in `handle_conn` (it takes over the connection to stream its
        // log) and never reaches `dispatch`; this arm exists only for match exhaustiveness.
        Request::DebugPortmap { .. } => Response::Error {
            message: "internal error: debug portmap must be handled by the log streamer".into(),
        },
        // `shutdown` is intercepted in `handle_conn` (it must answer the caller BEFORE stopping the
        // accept loop, which `dispatch`'s answer-afterwards shape cannot express) and never reaches
        // `dispatch`; this arm exists only for match exhaustiveness. It deliberately does NOT stop
        // the daemon: a `shutdown` that somehow arrived here took no refusal ladder, and a verb that
        // ends the process must never be reachable by a path that did not check the policy.
        Request::Shutdown => Response::Error {
            message: "internal error: shutdown must be handled by the connection loop".into(),
        },
        // `version` (Go `tailscale version --daemon` reads `Status.Version`). The daemon's version is
        // its own compile-time crate version — a constant, needing no backend lock or engine.
        Request::Version => Response::Version {
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
        // `get` (Go `tailscale get` / GetPrefs). Project the persisted prefs under a brief lock — no
        // engine round-trip, so it never head-of-line blocks. Shares `prefs_view()` with `status`.
        Request::GetPrefs => {
            let be = backend.lock().await;
            Response::Prefs(be.prefs_view())
        }
        // `switch --list` (Go `tailscale switch --list`). A read over the profile state dir.
        Request::ProfileList => {
            let be = backend.lock().await;
            Response::Profiles {
                profiles: be.list_profiles().await,
            }
        }
        // `metrics` (Go `tailscale metrics`). Off-lock device call (clone handle, drop lock) like the
        // other diagnostics; needs the node up (metrics come from the live engine).
        Request::Metrics => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::metrics(&dev),
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // Tailnet Lock (Go `ipn/localapi/tailnetlock.go`). The lock lives in the engine, so every
        // command needs the node up. Off-lock device calls: some wait for control.
        request @ (Request::LockStatus
        | Request::LockLog { .. }
        | Request::LockInit { .. }
        | Request::LockModify { .. }
        | Request::LockAffectedSigs { .. }
        | Request::LockSign { .. }
        | Request::LockSignAuthKey { .. }
        | Request::LockRecoveryStart { .. }
        | Request::LockRecoveryCosign { .. }
        | Request::LockRecoveryFinish { .. }
        | Request::LockDisable { .. }
        | Request::LockLocalDisable) => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::lock_command(&dev, request).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `dns status` (Go `tailscale dns status`, read-only). Off-lock device call; needs the node
        // up (the MagicDNS config comes from the live engine's netmap).
        Request::DnsStatus => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::dns_status(&dev).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `dns query <name> [type]` (Go `tailscale dns query`, read-only). Off-lock device call; needs
        // the node up (the query runs through the live engine's MagicDNS forwarder).
        Request::DnsQuery { name, qtype } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::dns_query(&dev, &name, qtype).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `dns-osconfig` (Go `serveDNSOSConfig`, `ipn/localapi/localapi.go:1707-1745`, write-gated
        // above): the host's base DNS config. Go's DNS manager exists whether or not the node is up,
        // so this needs no device. A brief lock reads the data path; the file read runs off-lock.
        Request::DnsOsConfig => {
            let tun = { backend.lock().await.prefs_tun() };
            Backend::dns_os_config(tun)
        }
        // `netcheck` (Go `tailscale netcheck`). Off-lock: the probes take seconds.
        Request::Netcheck {
            bind_address,
            bind_port,
        } => {
            let dev = { backend.lock().await.device_handle() };
            let bind = tailscale::ProbeBindConfig {
                bind_address,
                bind_port,
            };
            match dev {
                Some(dev) => Backend::netcheck(&dev, bind).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `exit-node suggest` (Go `tailscale exit-node suggest`, read-only). Off-lock device call;
        // needs the node up (the suggestion comes from the live netmap + measured DERP latency).
        Request::SuggestExitNode => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::suggest_exit_node(backend, &dev).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `debug rebind` (Go `tailscale debug rebind`, WRITE — re-creates the engine's UDP sockets).
        // Off-lock device call; needs the node up (there is no datapath to rebind otherwise). The
        // write-gate is enforced above by `auth::authorize`.
        Request::DebugRebind => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::rebind(&dev).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `debug restun`: force a STUN re-probe without rebinding the socket. Same off-lock,
        // node-must-be-up shape as `DebugRebind`; the write-gate is enforced above by `auth::authorize`.
        Request::DebugReStun => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::re_stun(&dev).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `debug statedir` (Go `tailscale debug statedir` → the LocalAPI `debug` route's `statedir`
        // action, which returns `TailscaleVarRoot()`): answer with the dir THIS daemon is using. That is
        // the only reason the CLI asks instead of resolving its own — a root daemon under a unit that
        // sets the dir and an unprivileged CLI resolve different paths from the same cascade. A brief
        // lock, no engine, so it answers with the node down too (Go's does). The write-gate is enforced
        // above by `auth::authorize`.
        Request::DebugStateDir => {
            let be = backend.lock().await;
            Response::StateDir {
                dir: be.state_dir().display().to_string(),
            }
        }
        // `reload-config` (Go `tailscaled`'s `reload-config` → `LocalBackend.ReloadConfig`): re-read the
        // `--config` file and adopt the changed fields into the running node. Like `Set`, this can drive
        // an off-lock device rebuild (when the node is up), so it goes through the `ipn::drive_reload_config`
        // free function — which mirrors `drive_set`'s three-phase lock discipline — rather than holding
        // the backend lock across the multi-second `Device::new` handshake. The daemon re-reads + merges
        // + persists under a brief lock, then rebuilds off-lock if a device is up; a node that is down
        // and is meant to be up starts in the background. `reload_config` fails only when the
        // file is now malformed (running node untouched); NOT being in config mode is a refusal, not
        // a failure.
        //
        // The reply is Go's bare `ok` bool, and a note if the node still needs a login. `LocalBackend.ReloadConfig` returns
        // `(ok bool, err error)` and the CLI — not the backend — owns the two operator-facing lines,
        // so the daemon deliberately sends no sentence of its own here: any wording invented at this
        // layer would diverge from `tailscale debug reload-config`'s output. The reconciled
        // `ReloadAction` is logged rather than returned, which is where it is actually useful (an
        // operator reading the daemon log after a reload that stopped their node).
        Request::ReloadConfig => match ipn::drive_reload_config_with_note(backend).await {
            Ok(Some((action, note))) => {
                tracing::info!(?action, "reload-config reconciled");
                Response::ReloadConfig {
                    reloaded: true,
                    note: note.map(Into::into),
                }
            }
            // Go's `(false, nil)`: no config in use, so nothing was reloaded and nothing failed.
            Ok(None) => {
                tracing::info!("reload-config: config mode not in use");
                Response::ReloadConfig {
                    reloaded: false,
                    note: None,
                }
            }
            Err(e) => Response::Error {
                message: format!("{e:#}"),
            },
        },
        // `service list` (Go `tailscale service list`, read-only). Off-lock device call; needs the
        // node up (the Service set is decoded from the self node's control-delivered capability map,
        // which only exists once a netmap has arrived — Go's handler answers `503 no netmap` here).
        Request::Services => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::services(&dev).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `syspolicy list`/`reload` (Go `tailscale syspolicy`, read-only). NO lock + NO device:
        // policy resolution reads OS/registered policy stores, independent of node lifecycle, so it
        // works whether or not the node is up (and never touches the engine). On Linux/Unix no store
        // is registered → an empty snapshot. The two verbs differ only in that `reload` forces a
        // re-read (a no-op while there are zero sources).
        Request::SyspolicyList => Backend::syspolicy_list(),
        Request::SyspolicyReload => Backend::syspolicy_reload(),
        // `check-ip-forwarding` (Go `serveCheckIPForwarding`, read-only): OS sysctl readiness probe.
        // Node-up independent (reads /proc, not the netmap); the transport mode (netstack vs TUN)
        // decides whether the check even applies. Brief lock just to read `prefs_tun()`.
        Request::CheckIpForwarding => {
            let tun = { backend.lock().await.prefs_tun() };
            Response::IpForwardingCheck {
                warning: crate::ipforward::forwarding_warning(tun),
            }
        }
        // `check-prefs` (Go `serveCheckPrefs`, write-gated above): validate a prospective prefs change
        // WITHOUT applying it. Composes the named overrides over the current prefs under a brief lock
        // and runs the bring-up validation; mutates nothing. `Ok`/`Error` like Go's `{}`/`{"Error":…}`.
        Request::CheckPrefs {
            exit_node,
            advertise_exit_node,
            advertise_routes,
            ssh,
            auto_update,
            prefs,
        } => {
            let can_change_user = ipn::ask_change_user(backend, prefs.as_deref(), ssh, false).await;
            let result = {
                let be = backend.lock().await;
                be.check_prefs_with_base(
                    prefs.as_deref(),
                    exit_node,
                    advertise_exit_node,
                    advertise_routes,
                    ssh,
                    auto_update,
                    can_change_user,
                )
                .await
            };
            match result {
                Ok(()) => Response::Ok {
                    message: "prefs are valid".into(),
                },
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        // `set-dns` (Go `serveSetDNS`, `ipn/localapi/localapi.go:1098-1115`, write-gated above):
        // publish a TXT record via control's `/machine/set-dns` RPC. Off-lock device call.
        Request::SetDns { name, value } => {
            if let Some(message) = crate::ipn::SET_DNS_UNAVAILABLE {
                return Response::Error {
                    message: message.into(),
                };
            }
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::set_dns(&dev, &name, &value).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `cert-domains` (Go `serveCertDomains`, `ipn/localapi/localapi.go:1128-1143`, read-only):
        // return the sorted list of DNS.CertDomains from the current netmap, or an empty list if no
        // netmap has been received yet (including when the node is down).
        Request::CertDomains => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::cert_domains(&dev).await,
                None => Response::CertDomains {
                    domains: Vec::new(),
                },
            }
        }
        Request::DerpMap => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::derp_map(&dev).await,
                None => Response::DerpMap { derp_map: None },
            }
        }
        Request::UserProfile { id } => {
            let dev = { backend.lock().await.device_handle() };
            Backend::user_profile(dev.as_deref(), id).await
        }
        Request::CertStatus { domain } => {
            let dev = { backend.lock().await.device_handle() };
            Backend::cert_status(dev.as_deref(), &domain)
        }
        Request::DebugNetmap => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::netmap(&dev).await,
                // Go's text for a node without a network map.
                None => Response::Error {
                    message: "no netmap".into(),
                },
            }
        }
        Request::DebugControlKnobs => {
            let dev = { backend.lock().await.device_handle() };
            Backend::control_knobs(dev.as_deref()).await
        }
        Request::RouteCheck { probe, timeout_ms } => {
            let dev = { backend.lock().await.device_handle() };
            let timeout = timeout_ms.map(std::time::Duration::from_millis);
            Backend::route_check(dev.as_deref(), probe, timeout).await
        }
        // `debug-optional-features` (Go `serveDebugOptionalFeatures`, `ipn/localapi/debug.go:565-572`,
        // read-only): report compiled-in optional features and `TS_DISABLE_FEATURE`. Node-up
        // independent, no lock needed.
        Request::DebugOptionalFeatures => {
            Response::OptionalFeatures(crate::featureknob::optional_features())
        }
        // `cert <domain>` (Go `tailscale cert`): issue a TLS cert+key via the tailnet ACME flow.
        // Off-lock device call (issuance is a control round-trip, potentially slow). Needs the node up
        // (issuance goes through the live engine's control connection); fail-closed without `acme`.
        Request::Cert {
            domain,
            min_validity_secs,
        } => {
            let dev = { backend.lock().await.device_handle() };
            // The wire carries whole seconds (an ACME lifetime is measured in days); `None` is Go's
            // zero duration, i.e. no minimum.
            let min_validity = min_validity_secs.map(std::time::Duration::from_secs);
            match dev {
                Some(dev) => Backend::cert_pair(&dev, &domain, min_validity).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `bugreport` (Go `tailscale bugreport`). Reads only daemon state under a brief lock (no
        // engine round-trip); works whether or not the node is up.
        //
        // `--diagnose` (Go `BugReportOpts.Diagnose` → `LocalBackend.Doctor`) adds the checks that DO
        // touch the OS and the engine, so they are gathered FIRST — engine handle cloned under a
        // brief lock, lock dropped, probe run off-lock — and only then is the lock retaken to build
        // the marker. That keeps the marker's "brief lock, no engine round-trip" promise true with
        // the flag on, exactly as the other off-lock diagnostics do it.
        Request::BugReport { note, diagnose } => {
            let probe = if diagnose {
                let dev = { backend.lock().await.device_handle() };
                Some(Backend::diagnose_probe(dev.as_deref()).await)
            } else {
                None
            };
            let be = backend.lock().await;
            be.bugreport(note.as_deref(), probe.as_ref()).await
        }
        // `serve status` (Go GetServeConfig, `ipn/localapi/serve.go:27-44`): read the persisted
        // serve config and its authoritative ETag under one brief lock.
        Request::GetServeConfig => {
            let (config, etag) = { backend.lock().await.serve_config_with_etag().await };
            Response::ServeConfig { config, etag }
        }
        // `serve tcp|https|http` / `serve reset` (Go SetServeConfig): persist the new config and
        // re-arm the serve runtime live (both lanes — TCP-forward accept loops + engine web serve)
        // when the node is up; see `Backend::set_serve_config_if_match`.
        Request::SetServeConfig {
            config,
            if_match,
            knows_services,
        } => {
            // Go refuses a path or `unix:` handler from anyone but root before it looks at the
            // ETag (`ipn/localapi/serve.go:55-63`), with 401 rather than the 403 of a missing write
            // permission, so the CLI adds no `--operator` hint to it.
            if let Some(message) = ipn::serve::serve_config_root_refusal(&config, peer_uid) {
                tracing::warn!(
                    peer_uid = ?peer_uid,
                    "denied LocalAPI set serve config: path or unix: handler from a non-root caller"
                );
                return Response::Error { message };
            }
            let mut be = backend.lock().await;
            // Under the same lock as the write. Go has no such check: there, too, an older client
            // deletes the services it cannot decode.
            if !knows_services
                && ipn::serve::drops_saved_services(&be.serve_config().await, &config)
            {
                return Response::Error {
                    message: "this client is too old to keep the services in the saved serve \
                              config; update tnet and try again"
                        .into(),
                };
            }
            // The ETag is checked inside, in Go's order (`ipn/ipnlocal/serve.go:355-383`).
            match be
                .set_serve_config_if_match(&config, if_match.as_deref())
                .await
            {
                Ok(()) => Response::Ok {
                    message: "serve config updated".to_string(),
                },
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        // `switch <id>` (Go `tailscale switch`). Tears down the current device + swaps the active
        // profile under the lock (the teardown is a bounded graceful shutdown, not the multi-second
        // `Device::new` handshake, so holding the lock is correct and keeps the swap atomic). The target
        // then starts, if its saved prefs want it up. The build runs on its own: this request holds the
        // profile gate, and an operator's `down` must not wait for it.
        //
        // An unknown target is refused with the device untouched (Go: `No profile named %q`); making
        // one is the separate `create_profile` request below.
        Request::SwitchProfile { target } => {
            let outcome = ipn::drive_switch_profile(backend, &target).await;
            let locked = backend.lock().await.is_config_locked();
            switch_outcome_response(outcome, locked)
        }
        // `switch --new <id>` (this fork's stand-in for the interactive `tailscale login` that
        // creates a profile upstream). Its own command rather than a flag on `switch_profile` so a
        // daemon that predates it cannot silently degrade the request into a plain switch — see
        // `Request::CreateProfile`.
        Request::CreateProfile { id } => {
            let mut be = backend.lock().await;
            let outcome = be.create_profile(&id).await;
            switch_outcome_response(outcome, be.is_config_locked())
        }
        // `login`'s first step (Go `LocalClient.SwitchToEmptyProfile`): move to a new, empty profile
        // so the login and its `--nickname` do not land on the profile the node was already on.
        Request::SwitchToEmptyProfile => {
            let mut be = backend.lock().await;
            // Resetting an unfinished profile in place must not let a caller that may not change
            // the data path (an operator) clear the host TUN settings with it.
            let keep_tun =
                crate::ipn::check_host_setting_caller(peer_uid, auth::current_euid(), "login")
                    .is_err();
            let outcome = be.switch_to_empty_profile_as(keep_tun).await;
            switch_outcome_response(outcome, be.is_config_locked())
        }
        // `switch remove <id>` (Go `tailscale switch remove`). Refuses an unknown profile, and the
        // reserved `default` one; the CURRENT profile is left alone and reported as a success, which
        // is what Go's `removeProfile` does (`Already on account %q`, exit 0) — see `DeleteOutcome`.
        Request::DeleteProfile { target } => {
            let mut be = backend.lock().await;
            match be.delete_profile(&target).await {
                // Report the resolved id, not the caller's argument (which may have been a name).
                Ok(outcome) => {
                    match &outcome {
                        crate::ipn::DeleteOutcome::Removed { id } => {
                            tracing::info!(profile = %id, "switch remove: profile deleted");
                        }
                        crate::ipn::DeleteOutcome::AlreadyCurrent { id } => {
                            tracing::info!(profile = %id, "switch remove: target is the current profile; nothing removed");
                        }
                    }
                    Response::Ok {
                        message: outcome.report(),
                    }
                }
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        // `logout` (Go `tailscale logout`): deregisters the node key with control, tears down, and
        // discards the on-disk key so the next `up` re-registers fresh — distinct from `down` (which
        // resumes). Backend::logout holds the lock for the whole sequence: the control-plane
        // deregister is a quick mailbox round-trip (like `set`'s live exit-node, not the multi-second
        // `Device::new` handshake the begin/finish split exists for), so keeping it atomic under the
        // one lock is correct and simplest — no concurrent `up` should interleave a half-logout.
        //
        // `--reason` (Go's, which travels as the base64 `X-Tailscale-Reason` header) is the
        // operator's justification, and it is now load-bearing: `Backend::logout` runs the always-on
        // gate (`ipn::alwayson`) first, so on a node whose policy file sets `AlwaysOn.Enabled` this
        // logout can be REFUSED — with Go's message — and the reason is what lifts the refusal when
        // `AlwaysOn.OverrideWithReason` is also set. The log line below is written before the
        // attempt, so a logout that is refused, or that fails later, still carries the justification
        // an operator reading the log wants attached to it. (The reason is still not forwarded to
        // control: the daemon does not use the engine's audit-log call yet, ask #41.)
        Request::Logout { reason } => {
            let mut be = backend.lock().await;
            if let Some(reason) = reason.as_deref() {
                tracing::info!(
                    peer_uid = ?peer_uid,
                    reason = %alwayson::sanitize_request_reason(reason),
                    "logout requested with an operator-supplied reason"
                );
            }
            match be
                .logout(alwayson::Actor::Operator {
                    reason: reason.as_deref(),
                })
                .await
            {
                Ok(()) => {
                    tracing::info!("logout: node deregistered + key wiped");
                    let mut message = "node logged out".to_string();
                    let next_start = be.next_start();
                    // The node is logged out. Nobody has to wait for the read of the config file.
                    drop(be);
                    if let Some(next_start) = next_start
                        && let Some(note) = next_start.login_note(CONFIG_READ_LIMIT).await
                    {
                        message.push_str(". ");
                        message.push_str(note);
                    }
                    Response::Ok { message }
                }
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        // `down` (Go `tailscale down`): clears want-running, keeping the node key so a later `up`
        // resumes. `--reason` (Go attaches it to the prefs edit as `apitype.RequestReasonKey`) gets
        // the same treatment as `logout --reason` and for the same reason: `Backend::down` runs the
        // same always-on gate, so a policy-managed node can refuse this `down`, and the log line is
        // written BEFORE the attempt so a refused or failed `down` is still explained.
        Request::Down { reason } => {
            let mut be = backend.lock().await;
            if let Some(reason) = reason.as_deref() {
                tracing::info!(
                    peer_uid = ?peer_uid,
                    reason = %alwayson::sanitize_request_reason(reason),
                    "down requested with an operator-supplied reason"
                );
            }
            match be
                .down(alwayson::Actor::Operator {
                    reason: reason.as_deref(),
                })
                .await
            {
                Ok(()) => {
                    tracing::info!("node down");
                    Response::Ok {
                        message: "node brought down".to_string(),
                    }
                }
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        // Read-only diagnostics (`ip`/`whois`/`ping`): these run engine calls that are NOT bounded
        // under the backend lock — `ping` in particular waits the caller's timeout (up to seconds),
        // and holding the lock across it would head-of-line block every concurrent `status`/`up`/
        // `down`. So we follow the same "clone the work out, drop the lock" discipline as `drive_up`:
        // lock only long enough to clone the engine handle (`device_handle()`), DROP the lock, then
        // run the engine call off-lock. `Some` reproduces each method's prior behavior; `None` is the
        // "node is not up" branch that used to live inside the method — except for `ip`, see below.
        // The backend methods build the typed reply verbatim (including their own bad-input error
        // responses).
        //
        // `ip` is the one read here that is NOT an engine operation: it asks what addresses this
        // node holds, and a node with no engine holds none. That is an answer, not a failure, so the
        // device-absent arm reports an EMPTY pair rather than "node is not up". Upstream settles it
        // the same way — Go's `runIP` reads `ips := st.TailscaleIPs` off the one `Status` it fetches,
        // and `Status` answers in every backend state with an empty `TailscaleIPs` when there is no
        // netmap, which is what lets `runIP` reach `no current Tailscale IPs; state: %v`. Splitting
        // that field out of `status` into its own request must not turn "none" into an error: it did,
        // and `tnet ip` on a Stopped/NeedsLogin node printed `error: node is not up` where Go prints
        // the state line. `whois`/`ping`/`id-token` keep the refusal — each needs a live engine to
        // perform an action, and there is no true answer to give without one.
        Request::Ip => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::ip_report(&dev).await,
                None => Response::Ip {
                    ipv4: None,
                    ipv6: None,
                },
            }
        }
        Request::Whois { ip, port, proto } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::whois(&dev, &ip, port, proto).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `id-token` (Go `tailscale id-token <aud>`): mint an OIDC JWT for this node via control.
        // Needs the live device (the issuance goes over the Noise connection), so it uses the same
        // off-lock `device_handle` clone as `whois`/`ping`; a control refusal becomes `Response::Error`
        // inside `Backend::id_token`, not a panic.
        Request::IdToken { audience } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => {
                    // Audit the GRANT of a sensitive op (minting an OIDC credential): the deny path is
                    // already logged at the auth gate above; log the successful grant too.
                    tracing::info!(peer_uid = ?peer_uid, %audience, "minted id-token");
                    Backend::id_token(&dev, &audience).await
                }
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        Request::Ping {
            ip,
            timeout_ms,
            ping_type,
            size,
        } => {
            if let Err(message) = Backend::validate_ping_params(&ip, ping_type.as_deref(), size) {
                return Response::Error { message };
            }
            // The guard is dropped at the end of this statement, before the reply is awaited.
            let reply = backend.lock().await.start_ping(
                &ip,
                timeout_ms,
                ping_type.as_deref(),
                size,
                access.can_write(),
            );
            reply.await
        }
        // `up` performs a multi-second control-plane handshake (`Device::new`). Doing that under the
        // backend lock would head-of-line block every concurrent `status`. `ipn::drive_up` runs the
        // three-phase split — lock briefly for begin_up → DROP the lock for the slow handshake →
        // lock briefly for finish_up → settle any superseded orphan off-lock — so a `down`/`up` that
        // lands mid-flight supersedes this one and no concurrent call is blocked. The SIGHUP reload
        // path shares this exact helper. See `ipn::drive_up`.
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
            advertise_tags,
            accept_routes,
            accept_dns,
            shields_up,
            ssh,
            operator,
            exit_node_allow_lan_access,
            linux_netfilter,
            advertise_connector,
            report_posture,
            reset,
            force_reauth,
            ephemeral,
            client_id,
            client_secret,
            id_token,
            audience,
            auth_exchange_attempts,
            expected_profile,
        } => {
            // The data path is a launch setting in Go; see `check_host_setting_caller`.
            // Non-owner operators cannot change TUN settings (or reset them via `--reset`), but
            // resubmitting already-saved unchanged TUN values is allowed so the revert guard and
            // authorization check agree.
            let host_setting_err =
                crate::ipn::check_host_setting_caller(peer_uid, auth::current_euid(), "up --tun")
                    .err();
            if let Some(ref message) = host_setting_err
                && (tun.is_some() || tun_name.is_some() || tun_mtu.is_some())
                && backend
                    .lock()
                    .await
                    .up_changes_tun_settings(tun, tun_name.as_deref(), tun_mtu)
            {
                tracing::warn!(
                    peer_uid = ?peer_uid,
                    "denied LocalAPI up: TUN settings from a caller that is not root or the daemon owner"
                );
                return Response::Error {
                    message: message.clone(),
                };
            }
            // Confine the plaintext authkey to the smallest scope: wrap it into a `SecretString`
            // right at the boundary and hand the engine path the secret. (The wire type stays
            // `String` because `SecretString` does not serialize.)
            let authkey = authkey.map(secrecy::SecretString::from);
            // Workload-identity-federation creds (Go `--client-id/--client-secret/--id-token/
            // --audience`): registration-time only, NOT prefs. Wrap the two secrets into
            // `SecretString` at the boundary, same as the authkey; the non-secret identifiers
            // (`client_id`/`audience`) pass through. `WifCreds::from_wire` returns `None` when no WIF
            // field was sent (the common authkey/interactive case), so the feature gate and the
            // engine-config plumbing are skipped entirely. When present AND the daemon was NOT built
            // with `identity-federation`, refuse loudly here rather than silently dropping the creds
            // (honest-omission — the engine would ignore them, so an operator must not think they
            // took effect).
            let wif = ipn::WifCreds::from_wire(
                client_id,
                client_secret,
                id_token,
                audience,
                auth_exchange_attempts,
            );
            if wif.is_some() && !ipn::identity_federation_built() {
                return Response::Error {
                    message: "workload-identity flags (--client-id/--client-secret/--id-token/\
                              --audience) require a daemon built with the `identity-federation` \
                              feature; this build does not have it"
                        .to_string(),
                };
            }
            let preserve_tun_on_reset = host_setting_err.is_some();
            // Go `applyImplicitPrefs` (`cmd/tailscale/cli/up.go:1162-1163`): when `up --reset`
            // omits `--operator`, preserve the invoking operator's own grant so the reset does not
            // lock them out of subsequent writes. An explicit `--operator=` still clears it.
            // `matched_operator` was resolved outside the profile gate and rechecked against
            // `(current_profile, operator_user)` under the gate, so no account lookup runs here.
            let preserve_operator_on_reset = reset && operator.is_none() && matched_operator;
            // The routing fields (exit node + advertised exit/routes) flow straight through to
            // prefs via `UpOptions`; their semantics are documented on the field types.
            let opts = ipn::UpOptions {
                hostname,
                control_url,
                tun,
                tun_name,
                tun_mtu,
                exit_node,
                advertise_exit_node,
                advertise_routes,
                advertise_tags,
                accept_routes,
                accept_dns,
                shields_up,
                ssh,
                operator,
                exit_node_allow_lan_access,
                linux_netfilter,
                advertise_connector,
                report_posture,
                reset,
                force_reauth,
                // `drive_up` decides: a policy can supply the key.
                has_auth_key: false,
                ephemeral,
                preserve_tun_on_reset,
                preserve_operator_on_reset,
                expected_profile,
            };
            // Three pure reads, all BEFORE `drive_up`, so a refusal leaves the node exactly as it was
            // (no teardown, no persist). They share one lock: a profile switch between them would let
            // the later ones answer with another profile's settings. `begin_up_checked` checks the
            // profile again under the lock that applies the settings.
            {
                let be = backend.lock().await;
                // A caller can pin the profile that it means, as `tnet login` does after
                // `SwitchToEmptyProfile`.
                if let Err(e) = be.check_expected_profile(opts.expected_profile.as_deref()) {
                    return Response::Error {
                        message: format!("{e:#}"),
                    };
                }
                // Accidental-revert guard (Go `checkForAccidentalSettingReverts`): unless this is a
                // `--reset` up, refuse an `up` that would silently revert a non-default pref it didn't
                // mention. On a non-empty result we return the structured reverts and the CLI renders
                // Go's "re-mention the current value of all non-default settings / pass --reset"
                // message. `--reset` opts out of the guard by construction (the operator accepts the
                // reverts).
                if !opts.reset {
                    let reverts = be.up_revert_guard_for_retry(&opts).await;
                    if !reverts.is_empty() {
                        return Response::RevertGuard { reverts };
                    }
                }
                // Control-URL change guard (Go `up`'s `can't change --login-server without
                // --force-reauth`): changing which control server a Running node talks to is a
                // re-registration, so refuse it unless `--force-reauth` (which performs that fresh
                // registration) is also set. Go returns the error before applying too. Unaffected: a
                // bare `up`, a change on a down node, a default-synonym swap, or `up --control-url X
                // --force-reauth`.
                if be.up_control_url_guard(&opts).await {
                    return Response::Error {
                        message: "can't change --login-server without --force-reauth".to_string(),
                    };
                }
            }
            match ipn::drive_up(backend, authkey, wif, opts).await {
                Ok(()) => {
                    tracing::info!("node up requested");
                    Response::Ok {
                        message: "node brought up".to_string(),
                    }
                }
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        // `set` patches individual prefs without an up/down cycle (the `tailscale set` analogue). Like
        // `up`, it reconciles a live device (and `exit_node` is applied live with no reconnect), so it
        // goes through `ipn::drive_set` for the same off-lock handshake discipline rather than holding
        // the backend lock across the reconfigure. The fields move 1:1 into `SetOptions`.
        Request::Set {
            hostname,
            accept_routes,
            accept_dns,
            shields_up,
            exit_node,
            advertise_exit_node,
            advertise_routes,
            advertise_tags,
            ssh,
            advertise_connector,
            auto_update,
            update_check,
            operator,
            nickname,
            report_posture,
            webclient,
            exit_node_allow_lan_access,
            linux_netfilter,
            expected_profile,
        } => {
            let opts = ipn::SetOptions {
                hostname,
                accept_routes,
                accept_dns,
                shields_up,
                exit_node,
                advertise_exit_node,
                advertise_routes,
                advertise_tags,
                ssh,
                advertise_connector,
                auto_update,
                update_check,
                operator,
                nickname,
                report_posture,
                webclient,
                exit_node_allow_lan_access,
                linux_netfilter,
                expected_profile,
            };
            // `tailscale set` with no flags names no prefs: reject it as a usage error before touching
            // the backend, rather than driving a no-op reconcile.
            if opts.is_empty() {
                return Response::Error {
                    message: "set: no preferences specified".into(),
                };
            }
            match ipn::drive_set(backend, opts).await {
                Ok(()) => {
                    // The Live-vs-Rebuild reconcile decision (the "why did my set reconnect?" signal)
                    // is logged inside `begin_set`, where the `SetAction` is decided — dispatch only
                    // sees `Ok(())` here. This line marks that the operator's `set` completed.
                    tracing::info!("set reconciled");
                    Response::Ok {
                        message: "preferences updated".to_string(),
                    }
                }
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        // Taildrop. `file_cp` and `file_get` run **slow, potentially unbounded** engine transfers
        // (an entire file over the overlay — `file_cp` has NO total deadline), so holding the backend
        // lock across them would freeze every concurrent `status`/`up`/`down` for the transfer's whole
        // duration — a daemon-wide DoS. We use the same clone-then-drop discipline as the diagnostics
        // above and as `drive_up`: lock only to clone the engine handle, DROP the lock, run the
        // transfer off-lock. `file_list` is a non-blocking store read (not part of that DoS) but takes
        // the identical shape for uniformity. The `None` arm is the prior in-method "node is not up"
        // branch. Each method builds the typed `Response` verbatim — no `Ok`/`Err` remap. `file_cp`/
        // `file_get` are writes (gated above); `file_list` is a read.
        //
        // NB: because the transfer runs off-lock holding only an `Arc` clone of the device, a
        // concurrent `down` may land mid-flight. It does not wait for the transfer: it stops the engine,
        // and the transfer ends with an error.
        //
        // Only the target check of `file cp` comes here, and it does not open `path`. The connection
        // loop sends every transfer to `serve_file_cp`.
        Request::FileCp {
            peer,
            target_only: true,
            ..
        } => {
            if let Err(message) =
                crate::ipn::check_path_caller(peer_uid, auth::current_euid(), "file cp")
            {
                tracing::warn!(
                    peer_uid = ?peer_uid,
                    "denied LocalAPI file cp: cross-uid daemon path access"
                );
                return Response::Error { message };
            }
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::file_cp_target(&dev, &peer).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        Request::FileCp { .. } => Response::Error {
            message: "internal error: file cp must be handled by the connection loop".into(),
        },
        Request::FileList { .. } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::file_list(&dev),
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `file cp --targets` enumerates eligible Taildrop peers. Read-only, off-lock like the other
        // diagnostics (the engine's `file_targets` awaits the peer set).
        Request::FileTargets => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::file_targets(&dev).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        Request::FileGet {
            name,
            dest,
            delete_after,
        } => {
            if let Err(message) =
                crate::ipn::check_path_caller(peer_uid, auth::current_euid(), "file get")
            {
                tracing::warn!(
                    peer_uid = ?peer_uid,
                    "denied LocalAPI file get: cross-uid daemon path access"
                );
                return Response::Error { message };
            }
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::file_get(&dev, &name, &dest, delete_after).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `file get <dir>` drains the whole inbox into a directory under a conflict policy. Off-lock
        // (the per-file copies can be large), like `file_get`/`file_cp`.
        Request::FileGetDir { dir, conflict } => {
            // `/dev/null` only deletes from the Taildrop inbox and never touches a host path.
            if dir != "/dev/null"
                && let Err(message) =
                    crate::ipn::check_path_caller(peer_uid, auth::current_euid(), "file get")
            {
                tracing::warn!(
                    peer_uid = ?peer_uid,
                    "denied LocalAPI file get dir: cross-uid daemon path access"
                );
                return Response::Error { message };
            }
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::file_get_dir(&dev, &dir, conflict).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
    }
}

/// Render the reply for the two profile-activation requests — `switch_profile` and `create_profile`,
/// which differ only in how the target id is arrived at and share `Backend::activate_profile`
/// underneath.
///
/// The reply distinguishes "already on it" from a real switch, and names the target's settled state
/// — see [`SwitchOutcome`](crate::ipn::SwitchOutcome). The daemon log carries the RESOLVED id, which
/// the caller's argument need not be (a `switch` target may have been a display name).
fn switch_outcome_response(
    result: anyhow::Result<crate::ipn::SwitchOutcome>,
    locked: bool,
) -> Response {
    match result {
        Ok(outcome) => {
            match &outcome {
                crate::ipn::SwitchOutcome::AlreadyCurrent { id } => {
                    tracing::info!(profile = %id, "switch: already on this profile; nothing changed");
                }
                crate::ipn::SwitchOutcome::Switched { id, state } => {
                    tracing::info!(profile = %id, state = state.as_str(), "switched profile (not started)");
                }
                crate::ipn::SwitchOutcome::Started { id, failed } => {
                    tracing::info!(profile = %id, ?failed, "switched profile and started it");
                }
            }
            Response::Ok {
                message: outcome.report(locked),
            }
        }
        Err(e) => Response::Error {
            message: format!("{e:#}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

    /// The read of the config file for the hint after a logout does not hold the backend.
    #[tokio::test]
    async fn a_logout_reads_the_config_file_without_the_backend_lock() {
        let dir = std::env::temp_dir().join(format!("tailnetd-logout-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The read of a FIFO waits for a writer.
        let file = dir.join("config.json");
        let made = std::process::Command::new("mkfifo").arg(&file).status();
        assert!(made.unwrap().success());
        let mut be = Backend::load(&dir).await.unwrap();
        be.set_config_source(crate::conffile::ConfigSource::File(file.clone()));
        let backend = Arc::new(Mutex::new(be));
        let logout = tokio::spawn({
            let backend = backend.clone();
            async move {
                let logout = Request::Logout { reason: None };
                Box::pin(dispatch(logout, Access::ReadWrite, None, &backend)).await
            }
        });
        // Returns when the logout has opened the file.
        let mut writer = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .await
            .unwrap();
        let free = tokio::time::timeout(std::time::Duration::from_secs(2), backend.lock()).await;
        let free = free.is_ok();
        let config = br#"{"version":"alpha0","AuthKey":"tskey-auth-FAKE"}"#;
        let _ = writer.write_all(config).await;
        let _ = writer.flush().await;
        drop(writer);
        let reply = logout.await.unwrap();
        assert!(free, "the logout holds the backend while it reads");
        let Response::Ok { message } = reply else {
            panic!("{reply:?}");
        };
        assert!(
            message.contains("the node logs in again when tailnetd starts"),
            "{message}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Go builds `Notify.SelfChange` on the netmap-update path, re-sending the self node every time.
    /// `project_notify` must therefore put the fetched self on a netmap frame, still stream the peers
    /// when no self could be fetched, and never let a self view leak onto a frame that is not a
    /// netmap tick.
    #[test]
    fn project_notify_attaches_self_only_to_a_netmap_frame() {
        let me = crate::localapi::SelfReport {
            stable_id: "nSELF1CNTRL".to_string(),
            name: "laptop.tail0123.ts.net".to_string(),
            ipv4: "100.64.0.1".to_string(),
            ipv6: "fd7a:115c:a1e0::1".to_string(),
            key_expiry: None,
        };

        let mut netmap = tailscale::Notify::default();
        netmap.net_map = Some(Vec::new());
        let view = project_notify(netmap.clone(), Some(me.clone())).expect("a netmap tick");
        assert_eq!(view.net_map, Some(Vec::new()));
        assert_eq!(view.self_change, Some(me.clone()));
        // The status snapshot is a once-per-session front-load, never an engine tick: a netmap
        // frame carrying self must not also carry one.
        assert!(
            view.initial_status.is_none(),
            "a netmap tick must not carry the initial_status snapshot: {view:?}"
        );

        // No self node to give (none yet, or the bounded fetch failed): the peers still stream.
        let view = project_notify(netmap, None).expect("a netmap tick without self");
        assert_eq!(view.net_map, Some(Vec::new()));
        assert!(view.self_change.is_none());

        // A frame that is not a netmap tick carries no self, even if one was offered.
        let mut url_only = tailscale::Notify::default();
        url_only.browse_to_url = Some("https://login.example.com/a/1".parse().unwrap());
        let view = project_notify(url_only, Some(me)).expect("a URL frame");
        assert!(view.net_map.is_none());
        assert!(
            view.self_change.is_none(),
            "self must not ride a non-netmap frame: {view:?}"
        );
    }

    /// While its first frame is owed something from the engine, `stream_notify` widens the engine mask to
    /// `INITIAL_STATE | INITIAL_NETMAP` so it can tell when the bus has read the engine. The widened
    /// frame must still reach the client carrying only the front-loads the client asked for.
    #[test]
    fn widened_initial_frame_forwards_only_the_requested_front_loads() {
        let url = url::Url::parse("https://login.example.com/a/nodekey").unwrap();
        let widened = || {
            let mut n = tailscale::Notify::default();
            n.state = Some(tailscale::DeviceState::NeedsLogin(url.clone()));
            n.net_map = Some(Vec::new());
            n.browse_to_url = Some(url.clone());
            n
        };

        // Status only: nothing of the engine's front-load is forwarded, so no engine view at all.
        assert_eq!(
            project_notify(retain_requested_initial(widened(), false, false), None),
            None
        );

        // Netmap only: the peer set, and no state or login URL riding along with it.
        let netmap_only = project_notify(retain_requested_initial(widened(), false, true), None)
            .expect("a netmap front-load was requested");
        assert_eq!(netmap_only.net_map, Some(Vec::new()));
        assert_eq!(netmap_only.state, None);
        assert_eq!(netmap_only.browse_to_url, None);

        // State only: the state and the login URL derived from it, and no peer set.
        let state_only = project_notify(retain_requested_initial(widened(), true, false), None)
            .expect("a state front-load was requested");
        assert_eq!(state_only.state.as_deref(), Some("NeedsLogin"));
        assert_eq!(state_only.browse_to_url, Some(url.to_string()));
        assert_eq!(state_only.net_map, None);

        // Both: the frame is forwarded whole.
        assert_eq!(
            retain_requested_initial(widened(), true, true),
            widened(),
            "nothing is stripped from a frame whose every front-load was asked for"
        );
    }

    /// The snapshot rides the session's first frame together with whatever part of the engine's
    /// initial frame the client asked for, and a client that asked for none of it is sent the
    /// snapshot alone.
    #[test]
    fn the_status_snapshot_shares_the_first_frame_with_the_requested_engine_front_load() {
        let report = crate::localapi::StatusReport {
            state: "Starting".to_string(),
            ..Default::default()
        };
        let mut engine = tailscale::Notify::default();
        engine.state = Some(tailscale::DeviceState::Connecting);
        engine.net_map = Some(Vec::new());

        // Neither `initial_state` nor `initial_netmap`: the widened engine frame contributes nothing.
        let status_only = with_initial_status(
            project_notify(retain_requested_initial(engine.clone(), false, false), None),
            report.clone(),
        );
        assert_eq!(
            status_only,
            crate::localapi::NotifyView {
                initial_status: Some(Box::new(report.clone())),
                ..Default::default()
            },
            "a status-only watcher must get the snapshot and no engine front-load"
        );

        // `initial_state` too: one frame carries the state and the snapshot.
        let with_state = with_initial_status(
            project_notify(retain_requested_initial(engine, true, false), None),
            report.clone(),
        );
        assert_eq!(with_state.state.as_deref(), Some("Starting"));
        assert_eq!(with_state.net_map, None);
        assert_eq!(with_state.initial_status.as_deref(), Some(&report));
    }

    /// Go mints `rands.HexString(16)` per watch: 16 hex characters, fresh each time. The id will key
    /// server-side state, so two connections must never share one.
    #[test]
    fn a_watch_session_id_is_sixteen_hex_chars_and_fresh_per_call() {
        let ids: Vec<String> = (0..64).map(|_| new_session_id().unwrap()).collect();
        for id in &ids {
            assert_eq!(id.len(), 16, "Go's rands.HexString(16) shape, got {id:?}");
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "lowercase hex, got {id:?}"
            );
        }
        let distinct: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(distinct.len(), ids.len(), "an id was reused: {ids:?}");
    }

    /// `initial_state` asks for the id: it rides the FIRST frame only (Go's field doc tells clients to
    /// store it because no later frame repeats it), while `version` rides every frame.
    #[test]
    fn the_session_id_rides_only_the_first_frame_and_the_version_rides_all() {
        let mut session = NotifySession::new(true).unwrap();
        assert!(session.pending_id().is_some());

        let first = session.stamp(crate::localapi::NotifyView {
            state: Some("Running".into()),
            ..Default::default()
        });
        let id = first
            .session_id
            .clone()
            .expect("the first frame of an initial_state watch carries the session id");
        assert_eq!(id.len(), 16);
        assert_eq!(first.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        assert_eq!(
            first.state.as_deref(),
            Some("Running"),
            "stamping keeps the payload"
        );
        assert_eq!(session.pending_id(), None);

        let second = session.stamp(crate::localapi::NotifyView::default());
        assert_eq!(second.session_id, None, "no later frame repeats the id");
        assert_eq!(second.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    }

    /// Go gates `SessionID` on `NotifyInitialState`: a watch that did not ask for it gets no id on
    /// any frame, but still gets the version on every one.
    #[test]
    fn a_watch_without_initial_state_gets_a_version_but_no_session_id() {
        let mut session = NotifySession::new(false).unwrap();
        assert_eq!(session.pending_id(), None);
        for _ in 0..2 {
            let frame = session.stamp(crate::localapi::NotifyView::default());
            assert_eq!(frame.session_id, None);
            assert_eq!(frame.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        }
    }

    /// Go's `sendToLocked` fills `Notify.Version` only when it is empty, so a version already on the
    /// frame survives the stamp.
    #[test]
    fn stamping_keeps_a_version_the_frame_already_has() {
        let kept = NotifySession::new(false)
            .unwrap()
            .stamp(crate::localapi::NotifyView {
                version: Some("other".to_string()),
                ..Default::default()
            });
        assert_eq!(kept.version.as_deref(), Some("other"));
    }

    /// The suggestion feed is a masked-watch feed like prefs and policy, so its frames are stamped
    /// too. Its front-load can be the FIRST frame of a watch (an `initial_state` +
    /// `suggested_exit_node` watch with no prefs/policy bit writes it before the engine's first
    /// frame), and then it is the frame that must carry the session id.
    #[tokio::test]
    async fn a_suggestion_frame_is_stamped_like_every_other_notify_frame() {
        let (client, server) = UnixStream::pair().expect("UnixStream::pair");
        let (_server_read, mut write_half) = server.into_split();
        let (client_read, _client_write) = client.into_split();
        let mut reader = BufReader::new(client_read);

        let mut session = NotifySession::new(true).unwrap();
        emit_suggested_exit_node_frame(&mut write_half, &mut session, "nodeid-first")
            .await
            .expect("write the first suggestion frame");
        emit_suggested_exit_node_frame(&mut write_half, &mut session, "nodeid-second")
            .await
            .expect("write the second suggestion frame");

        let mut frames = Vec::new();
        for _ in 0..2 {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read a frame");
            match serde_json::from_str::<Response>(&line).expect("a Response line") {
                Response::Notify(view) => frames.push(view),
                other => panic!("expected a notify frame, got {other:?}"),
            }
        }

        let first = &frames[0];
        assert_eq!(first.suggested_exit_node.as_deref(), Some("nodeid-first"));
        assert_eq!(first.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        let id = first
            .session_id
            .as_deref()
            .expect("the watch's first frame carries the session id, whichever feed wrote it");
        assert_eq!(id.len(), 16);

        let second = &frames[1];
        assert_eq!(second.suggested_exit_node.as_deref(), Some("nodeid-second"));
        assert_eq!(second.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        assert_eq!(second.session_id, None, "no later frame repeats the id");
    }

    // Exercise dispatch and all three inline write checks on the same read-only connection.
    // No stream permits are available, so nc and debug portmap must check access first.
    #[tokio::test]
    async fn read_only_peer_receives_endpoint_refusals_over_the_socket() {
        let (backend, dir) = down_backend("refusals").await;
        let (client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_conn(
            server,
            Access::ReadOnly,
            None,
            backend,
            Arc::new(ConnPool::new(0, 0)),
            Arc::new(Notify::new()),
        ));
        let mut peer = BufReader::new(client);
        for (request, expected) in [
            (r#"{"cmd":"profile_list"}"#, "profiles access denied"),
            (r#"{"cmd":"file_list"}"#, "file access denied"),
            (r#"{"cmd":"file_list","wait_sec":30}"#, "file access denied"),
            (
                r#"{"cmd":"dns_query","name":"example.com.","qtype":1}"#,
                "dns-query access denied",
            ),
            (
                r#"{"cmd":"nc","host":"peer","port":22}"#,
                "dial access denied",
            ),
            (
                r#"{"cmd":"debug_portmap","duration_ms":250}"#,
                "debug access denied",
            ),
            (r#"{"cmd":"shutdown"}"#, "shutdown access denied"),
            (r#"{"cmd":"down"}"#, "prefs write access denied"),
        ] {
            peer.get_mut()
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            let mut line = String::new();
            tokio::time::timeout(std::time::Duration::from_secs(5), peer.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                line,
                format!("{{\"kind\":\"error\",\"message\":\"{expected}\"}}\n"),
                "{request}"
            );
        }
        drop(peer);
        task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn disconnect_releases_a_parked_watch_permit_without_another_event() {
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!("tailnetd-watch-eof-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let permits = Arc::new(ConnPool::new(1, 0));
        for request in [
            r#"{"cmd":"watch","initial_status":true,"prefs":true,"policy":true}"#,
            r#"{"cmd":"watch"}"#,
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let task = tokio::spawn(handle_conn(
                server,
                Access::ReadOnly,
                None,
                backend.clone(),
                permits.clone(),
                Arc::new(Notify::new()),
            ));
            client
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            let mut reader = BufReader::new(client);
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            let response = serde_json::from_str::<Response>(&line).unwrap();
            assert!(matches!(
                response,
                Response::Notify(_) | Response::Status(_)
            ));
            assert_eq!(permits.available_permits(), 0);
            drop(reader);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("disconnect should end an idle watch")
                .unwrap()
                .unwrap();
            assert_eq!(permits.available_permits(), 1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    // --- foreground serve: owned by the watch session (Go `ipn/ipnlocal/local.go:4057`,
    // `serve.go:445-456`, `cmd/tailscale/cli/serve_v2.go:493-509`) ---------------------------------

    /// A device-less backend in a fresh state dir, with the netmap name a serve write needs (Go
    /// refuses any write without a netmap).
    async fn fg_backend(tag: &str) -> (std::path::PathBuf, Arc<Mutex<Backend>>) {
        let dir = std::env::temp_dir().join(format!("tailnetd-fg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = Backend::load(&dir).await.unwrap();
        be.set_netmap_name_for_test("host.tail1.ts.net");
        (dir, Arc::new(Mutex::new(be)))
    }

    /// One LocalAPI connection over a real Unix socket pair, served by `handle_conn` with write
    /// access, as a `tnet` client would see it.
    struct FgConn {
        reader: BufReader<tokio::net::unix::OwnedReadHalf>,
        writer: tokio::net::unix::OwnedWriteHalf,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    fn fg_connect(backend: &Arc<Mutex<Backend>>) -> FgConn {
        fg_connect_as(backend, None)
    }

    fn fg_connect_as(backend: &Arc<Mutex<Backend>>, peer_uid: Option<u32>) -> FgConn {
        let (client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_conn(
            server,
            Access::ReadWrite,
            peer_uid,
            backend.clone(),
            Arc::new(ConnPool::new(8, 0)),
            Arc::new(Notify::new()),
        ));
        let (read, writer) = client.into_split();
        FgConn {
            reader: BufReader::new(read),
            writer,
            task,
        }
    }

    impl FgConn {
        async fn send(&mut self, request: &Request) -> Response {
            let mut line = serde_json::to_vec(request).unwrap();
            line.push(b'\n');
            self.writer.write_all(&line).await.unwrap();
            let mut buf = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                self.reader.read_line(&mut buf),
            )
            .await
            .expect("a reply within 5s")
            .unwrap();
            serde_json::from_str(&buf).expect("a Response line")
        }

        /// Hang up, as a killed client does, and wait until the server has finished with the
        /// connection (its cleanup included).
        async fn hang_up(self) {
            drop(self.reader);
            drop(self.writer);
            tokio::time::timeout(std::time::Duration::from_secs(5), self.task)
                .await
                .expect("the connection ends when the client hangs up")
                .unwrap()
                .unwrap();
        }
    }

    /// Open the watch a foreground `tnet serve` opens and return its connection and session id.
    async fn fg_session(backend: &Arc<Mutex<Backend>>) -> (FgConn, String) {
        let mut conn = fg_connect(backend);
        conn.writer
            .write_all(b"{\"cmd\":\"watch\",\"initial_state\":true}\n")
            .await
            .unwrap();
        let first = next_notify_frame(&mut conn.reader).await;
        let id = first
            .session_id
            .expect("the first frame carries the session id");
        (conn, id)
    }

    async fn get_cfg(backend: &Arc<Mutex<Backend>>) -> crate::localapi::ServeConfig {
        let mut conn = fg_connect(backend);
        let Response::ServeConfig { config: cfg, .. } = conn.send(&Request::GetServeConfig).await
        else {
            panic!("GetServeConfig answers ServeConfig");
        };
        conn.hang_up().await;
        cfg
    }

    async fn set_cfg(
        backend: &Arc<Mutex<Backend>>,
        config: crate::localapi::ServeConfig,
    ) -> Result<(), String> {
        let mut conn = fg_connect(backend);
        let reply = conn
            .send(&Request::SetServeConfig {
                config,
                if_match: None,
                knows_services: true,
            })
            .await;
        conn.hang_up().await;
        match reply {
            Response::Ok { .. } => Ok(()),
            Response::Error { message } => Err(message),
            other => panic!("unexpected reply {other:?}"),
        }
    }

    fn tcp_cfg(port: u16, target: &str) -> crate::localapi::ServeConfig {
        let mut cfg = crate::localapi::ServeConfig::default();
        crate::ipn::serve::set_tcp_forward(&mut cfg, port, target.to_string());
        cfg
    }

    /// Put a foreground serve under `id`, the way `tnet serve` does: read the config, hang the
    /// session's own config off `Foreground`, write the whole document back.
    async fn add_fg(
        backend: &Arc<Mutex<Backend>>,
        id: &str,
        fg: crate::localapi::ServeConfig,
    ) -> Result<(), String> {
        let mut cfg = get_cfg(backend).await;
        cfg.foreground.insert(id.to_string(), fg);
        set_cfg(backend, cfg).await
    }

    fn fg_ids(cfg: &crate::localapi::ServeConfig) -> Vec<&str> {
        cfg.foreground.keys().map(String::as_str).collect()
    }

    #[tokio::test]
    async fn a_dropped_client_takes_its_foreground_serve_with_it() {
        let (dir, backend) = fg_backend("drop").await;
        set_cfg(&backend, tcp_cfg(8443, "127.0.0.1:5000"))
            .await
            .unwrap();
        let (conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        let live = get_cfg(&backend).await;
        assert_eq!(fg_ids(&live), [id.as_str()]);
        assert_eq!(live.foreground[&id], tcp_cfg(9000, "127.0.0.1:6000"));

        // No signal handler runs: the socket just closes, as with SIGKILL or a lost SSH session.
        conn.hang_up().await;
        assert_eq!(
            get_cfg(&backend).await,
            tcp_cfg(8443, "127.0.0.1:5000"),
            "the foreground serve is gone and the background one is untouched"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn each_foreground_session_removes_only_its_own_serve() {
        let (dir, backend) = fg_backend("two").await;
        let (a, id_a) = fg_session(&backend).await;
        let (b, id_b) = fg_session(&backend).await;
        assert_ne!(id_a, id_b);
        add_fg(&backend, &id_a, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        add_fg(&backend, &id_b, tcp_cfg(9001, "127.0.0.1:6001"))
            .await
            .unwrap();
        assert_eq!(get_cfg(&backend).await.foreground.len(), 2);

        a.hang_up().await;
        let left = get_cfg(&backend).await;
        assert_eq!(fg_ids(&left), [id_b.as_str()]);
        assert_eq!(left.foreground[&id_b], tcp_cfg(9001, "127.0.0.1:6001"));

        b.hang_up().await;
        assert_eq!(
            get_cfg(&backend).await,
            crate::localapi::ServeConfig::default()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_stale_tagged_write_cannot_drop_another_foreground_serve() {
        // Two foreground clients read the same config before either writes. Go refuses the second
        // write with 412 because its If-Match tag is stale (`ipn/ipnlocal/serve.go:372-383`), so it
        // cannot drop the first client's serve and end its watch.
        let (dir, backend) = fg_backend("etag").await;
        let (a, id_a) = fg_session(&backend).await;
        let (b, id_b) = fg_session(&backend).await;
        let snapshot = get_cfg(&backend).await;
        let tag = crate::ipn::serve::serve_config_etag(&snapshot);
        let tagged_write = |id: &str, fg| {
            let mut cfg = snapshot.clone();
            cfg.foreground.insert(id.to_string(), fg);
            let backend = Arc::clone(&backend);
            let tag = tag.clone();
            async move {
                let mut conn = fg_connect(&backend);
                let reply = conn
                    .send(&Request::SetServeConfig {
                        config: cfg,
                        if_match: Some(tag),
                        knows_services: true,
                    })
                    .await;
                conn.hang_up().await;
                reply
            }
        };
        assert!(matches!(
            tagged_write(&id_a, tcp_cfg(9000, "127.0.0.1:6000")).await,
            Response::Ok { .. }
        ));
        match tagged_write(&id_b, tcp_cfg(9001, "127.0.0.1:6001")).await {
            Response::Error { message } => assert!(message.contains("etag mismatch"), "{message}"),
            other => panic!("a stale write must be refused, got {other:?}"),
        }
        let live = get_cfg(&backend).await;
        assert_eq!(
            fg_ids(&live),
            [id_a.as_str()],
            "A's serve survives B's stale write"
        );
        // A fresh read gives B the current tag, and its retry lands next to A's serve.
        let mut retry = live.clone();
        retry
            .foreground
            .insert(id_b.clone(), tcp_cfg(9001, "127.0.0.1:6001"));
        let mut conn = fg_connect(&backend);
        let reply = conn
            .send(&Request::SetServeConfig {
                config: retry,
                if_match: Some(crate::ipn::serve::serve_config_etag(&live)),
                knows_services: true,
            })
            .await;
        conn.hang_up().await;
        assert!(matches!(reply, Response::Ok { .. }), "{reply:?}");
        assert_eq!(get_cfg(&backend).await.foreground.len(), 2);
        a.hang_up().await;
        b.hang_up().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn tagged_set(
        backend: &Arc<Mutex<Backend>>,
        config: crate::localapi::ServeConfig,
        tag: &str,
    ) -> Result<(), String> {
        let mut conn = fg_connect(backend);
        let reply = conn
            .send(&Request::SetServeConfig {
                config,
                if_match: Some(tag.to_string()),
                knows_services: true,
            })
            .await;
        conn.hang_up().await;
        match reply {
            Response::Ok { .. } => Ok(()),
            Response::Error { message } => Err(message),
            other => panic!("unexpected reply {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_older_client_cannot_delete_the_services_it_does_not_know() {
        let (dir, backend) = fg_backend("old-client-services").await;
        let mut saved = tcp_cfg(9000, "127.0.0.1:6000");
        saved
            .services
            .insert("svc:web".into(), crate::localapi::ServiceConfig::default());
        saved.drained_services.insert("svc:web".into());
        {
            let mut be = backend.lock().await;
            be.set_serve_config(&saved).await.unwrap();
        }
        let tag = crate::ipn::serve::serve_config_etag(&saved);
        // What an older client sends: its own edit, the current tag, no services and no mark.
        let old_line = format!(
            r#"{{"cmd":"set_serve_config","config":{{"TCP":{{"9001":{{"TCPForward":"127.0.0.1:6001"}}}}}},"if_match":"{tag}"}}"#
        );
        let old: Request = serde_json::from_str(&old_line).unwrap();
        assert!(matches!(
            &old,
            Request::SetServeConfig {
                knows_services: false,
                ..
            }
        ));
        let mut conn = fg_connect(&backend);
        let reply = conn.send(&old).await;
        conn.hang_up().await;
        assert!(
            matches!(&reply, Response::Error { message } if message.contains("too old")),
            "{reply:?}"
        );
        assert_eq!(get_cfg(&backend).await, saved, "nothing was written");

        // A client that knows the fields deletes them on purpose.
        assert_eq!(
            tagged_set(&backend, tcp_cfg(9001, "127.0.0.1:6001"), &tag).await,
            Ok(())
        );
        assert!(get_cfg(&backend).await.services.is_empty());
        // With no service left to lose, the older client's write goes through again.
        let tag = crate::ipn::serve::serve_config_etag(&get_cfg(&backend).await);
        let old: Request = serde_json::from_str(
            &old_line.replace(old_line.split('"').rev().nth(1).unwrap(), &tag),
        )
        .unwrap();
        let mut conn = fg_connect(&backend);
        let reply = conn.send(&old).await;
        conn.hang_up().await;
        assert!(matches!(reply, Response::Ok { .. }), "{reply:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_cp_without_progress_routes_to_cancellable_handler() {
        let mk = |progress, target_only| Request::FileCp {
            path: "/tmp/file.bin".into(),
            peer: "peer".into(),
            name: None,
            progress,
            target_only,
            stable_id: None,
        };
        assert!(
            is_cancellable_file_cp(&mk(false, false)),
            "file cp without progress must route through serve_file_cp"
        );
        assert!(
            is_cancellable_file_cp(&mk(true, false)),
            "file cp with progress must route through serve_file_cp"
        );
        assert!(
            !is_cancellable_file_cp(&mk(false, true)),
            "target-only check stays on dispatch"
        );
    }

    #[tokio::test]
    async fn a_client_that_hangs_up_cancels_a_stalled_file_cp() {
        struct Cancelled(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Cancelled {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        for with_progress in [false, true] {
            let (server, client) = tokio::net::UnixStream::pair().unwrap();
            let (read, mut write) = server.into_split();
            let mut reader = BufReader::new(read);
            let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let guard = Cancelled(Arc::clone(&cancelled));
            // Keep any progress sender open and silent, as in a stalled transfer.
            let (_lines, progress) = if with_progress {
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };
            let send = async move {
                let _guard = guard;
                std::future::pending::<Response>().await
            };
            let relay = relay_file_cp(&mut reader, &mut write, progress, send);
            tokio::pin!(relay);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(50), &mut relay)
                    .await
                    .is_err(),
                "a connected client keeps the transfer (progress={with_progress})"
            );
            drop(client);
            let ended = tokio::time::timeout(std::time::Duration::from_secs(5), &mut relay)
                .await
                .expect("a hang-up ends the relay");
            assert!(ended.unwrap().is_none());
            assert!(
                cancelled.load(std::sync::atomic::Ordering::SeqCst),
                "the transfer was dropped (progress={with_progress})"
            );
        }
    }

    #[tokio::test]
    async fn a_client_that_half_closes_write_does_not_cancel_file_cp() {
        for with_progress in [false, true] {
            let (server, mut client) = tokio::net::UnixStream::pair().unwrap();
            let (read, mut write) = server.into_split();
            let mut reader = BufReader::new(read);
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let (_lines, progress) = if with_progress {
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };
            let send = async move {
                let _ = done_rx.await;
                Response::Ok {
                    message: "sent".into(),
                }
            };
            // Half-close only the client's write side: the client is still reading its reply.
            client.shutdown().await.unwrap();
            let relay = relay_file_cp(&mut reader, &mut write, progress, send);
            tokio::pin!(relay);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(250), &mut relay)
                    .await
                    .is_err(),
                "a half-closed client must not cancel the transfer (progress={with_progress})"
            );
            let _ = done_tx.send(());
            let reply = tokio::time::timeout(std::time::Duration::from_secs(5), &mut relay)
                .await
                .expect("the transfer finishes")
                .unwrap()
                .expect("the client is still reading");
            assert!(matches!(reply, Response::Ok { .. }), "{reply:?}");
        }
    }

    /// A switch that waits while the checks of an `up` run must not get between them: the answer
    /// would then show the settings of the other profile.
    #[tokio::test]
    async fn a_profile_switch_does_not_get_between_the_checks_of_an_up() {
        let (dir, backend) = fg_backend("up-checks-race").await;
        let created = Box::pin(dispatch(
            Request::CreateProfile { id: "other".into() },
            Access::ReadWrite,
            None,
            &backend,
        ))
        .await;
        assert!(matches!(created, Response::Ok { .. }), "{created:?}");
        let mut be = backend.lock().await;
        be.begin_set(crate::ipn::SetOptions {
            hostname: Some("prod-host".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        be.switch_profile("default").await.unwrap();
        // Only a profile that has logged in has settings that an `up` can revert by accident.
        let file = dir.join("profiles/other/prefs.json");
        let mut prefs: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        prefs["has_logged_in"] = true.into();
        std::fs::write(&file, prefs.to_string()).unwrap();
        // While the lock is held, the `up` queues for it first and the switch second.
        let up = serde_json::from_str(
            r#"{"cmd":"up","accept_routes":true,"expected_profile":"default"}"#,
        )
        .unwrap();
        let (reply, (), ()) = tokio::join!(
            Box::pin(dispatch(up, Access::ReadWrite, None, &backend)),
            async {
                backend.lock().await.switch_profile("other").await.unwrap();
            },
            async { drop(be) },
        );
        assert!(
            matches!(&reply, Response::Error { message } if message.contains("tnet login")),
            "{reply:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn login_up_refuses_profile_switch_race_without_storing() {
        let (dir, backend) = fg_backend("login-profile-race").await;
        // Seed a second profile (`other`) with its own hostname and nickname.
        let created = Box::pin(dispatch(
            Request::CreateProfile { id: "other".into() },
            Access::ReadWrite,
            None,
            &backend,
        ))
        .await;
        assert!(matches!(created, Response::Ok { .. }), "{created:?}");
        {
            let mut be = backend.lock().await;
            be.begin_set(crate::ipn::SetOptions {
                hostname: Some("prod-host".into()),
                nickname: Some(Some("prod".into())),
                ..Default::default()
            })
            .await
            .expect("seed other profile");
        }
        // Step 1: `tnet login` switches back to `default` / empty profile.
        let sw_def = Box::pin(dispatch(
            Request::SwitchProfile {
                target: "default".into(),
            },
            Access::ReadWrite,
            None,
            &backend,
        ))
        .await;
        assert!(matches!(sw_def, Response::Ok { .. }), "{sw_def:?}");
        let reply = Box::pin(dispatch(
            Request::SwitchToEmptyProfile,
            Access::ReadWrite,
            None,
            &backend,
        ))
        .await;
        let Response::Ok { message } = reply else {
            panic!("expected SwitchToEmptyProfile Ok, got {reply:?}");
        };
        let empty_profile = crate::ipn::SwitchOutcome::parse_profile_id(&message)
            .expect("SwitchToEmptyProfile report must carry the active profile id");
        assert_eq!(empty_profile, backend.lock().await.current_profile_id());
        assert_ne!(empty_profile, "other");

        // Step 2: another authorised client switches to `other` before `login`'s `set`/`up` arrive.
        let sw = Box::pin(dispatch(
            Request::SwitchProfile {
                target: "other".into(),
            },
            Access::ReadWrite,
            None,
            &backend,
        ))
        .await;
        assert!(matches!(sw, Response::Ok { .. }), "{sw:?}");

        // Step 3a: `login --nickname=work`'s `set` arrives pinned to `empty_profile` and is refused.
        let set_nick = Request::Set {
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
            nickname: Some(Some("work".into())),
            report_posture: None,
            webclient: None,
            exit_node_allow_lan_access: None,
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            expected_profile: Some(empty_profile.clone()),
        };
        let set_reply = Box::pin(dispatch(set_nick, Access::ReadWrite, None, &backend)).await;
        assert!(
            matches!(
                &set_reply,
                Response::Error { message }
                    if message.contains(&empty_profile)
                        && message.contains("other")
                        && message.contains("tnet login")
            ),
            "expected profile mismatch error for set, got {set_reply:?}"
        );
        assert_eq!(
            backend.lock().await.prefs_view().nickname.as_deref(),
            Some("prod"),
            "other profile nickname must be untouched"
        );

        // Step 3b: `login`'s `up` arrives with settings meant for `empty_profile`.
        let up = Request::Up {
            authkey: None,
            control_url: Some("http://127.0.0.1:1".into()),
            hostname: Some("login-host".into()),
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
            expected_profile: Some(empty_profile.clone()),
        };
        let reply = Box::pin(dispatch(up, Access::ReadWrite, None, &backend)).await;
        assert!(
            matches!(
                &reply,
                Response::Error { message }
                    if message.contains(&empty_profile)
                        && message.contains("other")
                        && message.contains("tnet login")
            ),
            "expected profile mismatch error, got {reply:?}"
        );
        assert_eq!(
            backend.lock().await.prefs_view().hostname.as_deref(),
            Some("prod-host"),
            "other profile must be untouched"
        );
        assert!(
            !backend.lock().await.wants_running(),
            "other profile must not have been brought up"
        );

        // Step 4: older clients omitting `expected_profile` on `set` and `up` still work as before.
        let legacy_set: Request = serde_json::from_str(r#"{"cmd":"set","nickname":"legacy-nick"}"#)
            .expect("deserialize legacy set without expected_profile");
        assert!(matches!(
            &legacy_set,
            Request::Set {
                expected_profile: None,
                ..
            }
        ));
        let legacy_set_reply =
            Box::pin(dispatch(legacy_set, Access::ReadWrite, None, &backend)).await;
        assert!(
            matches!(legacy_set_reply, Response::Ok { .. }),
            "legacy set without expected_profile must still succeed: {legacy_set_reply:?}"
        );
        assert_eq!(
            backend.lock().await.prefs_view().nickname.as_deref(),
            Some("legacy-nick")
        );

        let legacy: Request = serde_json::from_str(
            r#"{"cmd":"up","control_url":"http://127.0.0.1:1","hostname":"legacy-host","force_reauth":true}"#,
        )
        .expect("deserialize legacy up without expected_profile");
        assert!(matches!(
            &legacy,
            Request::Up {
                expected_profile: None,
                ..
            }
        ));
        let legacy_reply = Box::pin(dispatch(legacy, Access::ReadWrite, None, &backend)).await;
        assert!(
            matches!(legacy_reply, Response::Ok { .. }),
            "legacy client without expected_profile must still succeed: {legacy_reply:?}"
        );
        assert_eq!(
            backend.lock().await.prefs_view().hostname.as_deref(),
            Some("legacy-host")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn get_serve_config_wire_reply_carries_authoritative_etag() {
        // Go `ipn/localapi/serve.go:32-44,65-70`: GET serve-config returns the config together with
        // its authoritative ETag, which SetServeConfig accepts when fresh and rejects when stale.
        let (dir, backend) = fg_backend("etag-wire").await;
        let mut conn = fg_connect(&backend);
        let reply = conn.send(&Request::GetServeConfig).await;
        conn.hang_up().await;
        let wire = serde_json::to_value(&reply).unwrap();
        let expected =
            crate::ipn::serve::serve_config_etag(&crate::localapi::ServeConfig::default());
        let tag1 = wire
            .get("etag")
            .and_then(|v| v.as_str())
            .expect("GetServeConfig wire reply must include etag")
            .to_string();
        assert_eq!(tag1, expected);

        // Set A with the returned tag succeeds.
        assert_eq!(
            tagged_set(&backend, tcp_cfg(9000, "127.0.0.1:6000"), &tag1).await,
            Ok(())
        );
        // Set B with the now-stale tag fails with etag mismatch and does not overwrite A.
        let err = tagged_set(&backend, tcp_cfg(9001, "127.0.0.1:6001"), &tag1)
            .await
            .unwrap_err();
        assert!(err.contains("etag mismatch"), "{err}");

        // A fresh GetServeConfig returns A and a new ETag; Set B with the new ETag succeeds.
        let mut conn = fg_connect(&backend);
        let Response::ServeConfig {
            config: live,
            etag: tag2,
        } = conn.send(&Request::GetServeConfig).await
        else {
            panic!("GetServeConfig must answer ServeConfig");
        };
        conn.hang_up().await;
        assert!(live.tcp.contains_key("9000"));
        assert!(!live.tcp.contains_key("9001"));
        assert_ne!(tag2, tag1);
        assert_eq!(
            tagged_set(&backend, tcp_cfg(9001, "127.0.0.1:6001"), &tag2).await,
            Ok(())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_empty_etag_writes_unconditionally() {
        // Go: "If it is an empty string, then the config will be overwritten"
        // (`ipn/ipnlocal/serve.go:343-344`, checked as `etag != ""` at line 375).
        let (dir, backend) = fg_backend("etag-empty").await;
        set_cfg(&backend, tcp_cfg(8443, "127.0.0.1:5000"))
            .await
            .unwrap();
        tagged_set(&backend, tcp_cfg(9000, "127.0.0.1:6000"), "")
            .await
            .unwrap();
        assert_eq!(get_cfg(&backend).await, tcp_cfg(9000, "127.0.0.1:6000"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `ready` runs when the socket takes connections, also while another task holds the backend.
    #[tokio::test]
    async fn ready_runs_with_the_socket_open_and_the_backend_busy() {
        let dir = std::env::temp_dir().join(format!("tailnetd-ready-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s");
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let busy = backend.lock().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = serve_with_ready(&sock, Arc::clone(&backend), std::future::pending(), || {
            let _ = tx.send(std::os::unix::net::UnixStream::connect(&sock).is_ok());
        });
        let connected = tokio::select! {
            r = server => panic!("the server stopped: {r:?}"),
            r = tokio::time::timeout(std::time::Duration::from_secs(10), rx) => r,
        };
        drop(busy);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(connected.expect("ready waits for the backend").unwrap());
    }

    #[tokio::test]
    async fn set_serve_config_refuses_targeting_the_localapi_socket() {
        // Go `ipn/ipnlocal/serve.go:389-391,933-947,1941-1971`: SetServeConfig refuses any
        // `unix:` target (Web proxy, TCP forward, or Foreground) that points at the LocalAPI
        // socket, directly or via symlink.
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-serve-localapi-refusal-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("tailnetd.sock");
        let link = dir.join("alias.sock");
        let other = dir.join("other.sock");
        let _other_listener = tokio::net::UnixListener::bind(&other).unwrap();

        let mut be = Backend::load(&dir).await.unwrap();
        be.set_netmap_name_for_test("node.tail.ts.net");
        let backend = Arc::new(Mutex::new(be));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server_be = Arc::clone(&backend);
        let server_sock = sock.clone();
        let server_task = tokio::spawn(async move {
            serve(&server_sock, server_be, async {
                let _ = rx.await;
            })
            .await
        });
        // Wait until `serve()` answers a `Version` probe over the socket, guaranteeing the
        // `localapi_socket_path` metadata lookup completed and the accept loop is live.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "LocalAPI server did not answer Version before deadline"
            );
            if let Ok(mut client) = UnixStream::connect(&sock).await {
                let mut req = serde_json::to_vec(&Request::Version).expect("encode Version");
                req.push(b'\n');
                if client.write_all(&req).await.is_ok() {
                    let mut reader = BufReader::new(client);
                    let mut resp_line = String::new();
                    if reader.read_line(&mut resp_line).await.is_ok()
                        && matches!(
                            serde_json::from_str::<Response>(resp_line.trim()),
                            Ok(Response::Version { .. })
                        )
                    {
                        break;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        std::os::unix::fs::symlink(&sock, &link).unwrap();

        // Dispatch as root (`peer_uid = Some(0)`) so the non-root `unix:` gate
        // (`serve_config_root_refusal`) does not preempt the LocalAPI-socket refusal check;
        // `serve()` above already populated `localapi_socket_path` on `backend`.
        let send_one = |req: Request| {
            let backend = Arc::clone(&backend);
            async move { dispatch(req, Access::ReadWrite, Some(0), &backend).await }
        };

        // 1. Direct TCP forward to `unix:<socket>` is refused.
        let tcp_direct = tcp_cfg(9000, &format!("unix:{}", sock.display()));
        match send_one(Request::SetServeConfig {
            config: tcp_direct,
            if_match: None,
            knows_services: true,
        })
        .await
        {
            Response::Error { message } => assert_eq!(
                message,
                "serving to the tailscaled socket is prohibited for security reasons"
            ),
            other => panic!("expected refusal for direct TCP unix target, got {other:?}"),
        }

        // 2. Symlink to the LocalAPI socket is also refused.
        let tcp_symlink = tcp_cfg(9000, &format!("unix:{}", link.display()));
        match send_one(Request::SetServeConfig {
            config: tcp_symlink,
            if_match: None,
            knows_services: true,
        })
        .await
        {
            Response::Error { message } => assert_eq!(
                message,
                "serving to the tailscaled socket is prohibited for security reasons"
            ),
            other => panic!("expected refusal for symlink TCP unix target, got {other:?}"),
        }

        // 3. Foreground Web proxy targeting `unix:<socket>` is refused.
        let mut fg_inner = crate::localapi::ServeConfig::default();
        fg_inner.tcp.insert(
            "443".into(),
            crate::localapi::TcpPortHandler {
                https: true,
                ..Default::default()
            },
        );
        fg_inner.web.insert(
            "node.tail.ts.net:443".into(),
            crate::localapi::WebServerConfig {
                handlers: std::collections::BTreeMap::from([(
                    "/".into(),
                    crate::localapi::HttpHandler {
                        proxy: format!("unix:{}", sock.display()),
                        ..Default::default()
                    },
                )]),
            },
        );
        let mut fg_outer = crate::localapi::ServeConfig::default();
        fg_outer.foreground.insert("sess-1".into(), fg_inner);
        match send_one(Request::SetServeConfig {
            config: fg_outer,
            if_match: None,
            knows_services: true,
        })
        .await
        {
            Response::Error { message } => assert_eq!(
                message,
                "serving to the tailscaled socket is prohibited for security reasons"
            ),
            other => panic!("expected refusal for foreground web unix target, got {other:?}"),
        }

        // 4. A different unix socket is NOT refused by this check. (The engine may still refuse a
        // `unix:` TCP forward it cannot dial; that is a different refusal.)
        let tcp_other = tcp_cfg(9000, &format!("unix:{}", other.display()));
        match send_one(Request::SetServeConfig {
            config: tcp_other,
            if_match: None,
            knows_services: true,
        })
        .await
        {
            Response::Ok { .. } => {}
            Response::Error { message } => assert_ne!(
                message, "serving to the tailscaled socket is prohibited for security reasons",
                "a different unix socket must not hit the LocalAPI-socket refusal"
            ),
            other => panic!("unexpected reply for another unix target: {other:?}"),
        }

        let _ = tx.send(());
        server_task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn shields_up_and_a_nil_netmap_are_refused_before_the_etag_is_checked() {
        // Go refuses Funnel under shields-up and a write without a netmap before it compares the
        // ETag (`ipn/ipnlocal/serve.go:355-383`), so a stale tag does not hide either reason.
        let (dir, backend) = fg_backend("etag-order").await;
        let mut funnel = tcp_cfg(443, "127.0.0.1:3000");
        funnel.tcp.get_mut("443").unwrap().https = true;
        crate::ipn::serve::set_funnel(&mut funnel, "host.tail1.ts.net", 443, true);
        crate::ipn::drive_set(
            &backend,
            crate::ipn::SetOptions {
                shields_up: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            tagged_set(&backend, funnel, "stale").await,
            Err("Unable to turn on Funnel while shields-up is enabled".to_string())
        );

        let no_netmap = Backend::load(&dir).await.unwrap();
        *backend.lock().await = no_netmap;
        assert_eq!(
            tagged_set(&backend, tcp_cfg(9000, "127.0.0.1:6000"), "stale").await,
            Err("netMap is nil".to_string())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_background_edit_made_during_a_foreground_serve_survives_its_end() {
        let (dir, backend) = fg_backend("bgedit").await;
        let (conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        // Another client edits the background config while the foreground serve runs: a
        // read-modify-write, so it carries the live `Foreground` map back unchanged.
        let mut edit = get_cfg(&backend).await;
        crate::ipn::serve::set_tcp_forward(&mut edit, 8080, "127.0.0.1:7000".into());
        set_cfg(&backend, edit).await.unwrap();
        assert_eq!(fg_ids(&get_cfg(&backend).await), [id.as_str()]);

        conn.hang_up().await;
        assert_eq!(
            get_cfg(&backend).await,
            tcp_cfg(8080, "127.0.0.1:7000"),
            "ending the session must not roll the background config back"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn foreground_cleanup_survives_connection_task_abort() {
        let (dir, backend) = fg_backend("abort").await;
        let (conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        // Force cancellation while a writer owns the mutex. Cleanup must still run once it is
        // released, as with Go's deferred DeleteForegroundSession (local.go:4057).
        let writer = backend.lock().await;
        let stale = writer.serve_config().await;
        assert_eq!(fg_ids(&stale), [id.as_str()]);
        conn.task.abort();
        assert!(conn.task.await.unwrap_err().is_cancelled());
        drop(writer);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !get_cfg(&backend).await.foreground.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborting the watch must release the serve");
        set_cfg(&backend, stale).await.unwrap();
        assert!(get_cfg(&backend).await.foreground.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn foreground_reset_invalidates_id_before_watch_can_resume() {
        let (dir, backend) = fg_backend("stale").await;
        let (conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        let mut writer = backend.lock().await;
        let mut stale = writer.serve_config().await;
        assert_eq!(fg_ids(&stale), [id.as_str()]);
        // Two writes before the canceled watcher can reacquire the lock. A stale read-modify-write
        // may change the background but must not re-arm the canceled session (serve.go:410-425).
        writer.set_serve_config(&Default::default()).await.unwrap();
        crate::ipn::serve::set_tcp_forward(&mut stale, 8080, "127.0.0.1:7000".into());
        writer.set_serve_config(&stale).await.unwrap();
        assert_eq!(writer.serve_config().await, tcp_cfg(8080, "127.0.0.1:7000"));
        drop(writer);
        conn.hang_up().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_daemon_restart_does_not_bring_a_foreground_serve_back() {
        let (dir, backend) = fg_backend("restart").await;
        set_cfg(&backend, tcp_cfg(8443, "127.0.0.1:5000"))
            .await
            .unwrap();
        let (_conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();

        assert_eq!(fg_ids(&get_cfg(&backend).await), [id.as_str()]);
        let on_disk =
            std::fs::read_to_string(crate::ipn::serve::config_path(&dir, "default")).unwrap();
        assert!(
            !on_disk.contains("Foreground"),
            "never persisted: {on_disk}"
        );
        // A new daemon process over the same state dir (the old one died with the session open).
        let restarted = Backend::load(&dir).await.unwrap();
        assert_eq!(
            restarted.serve_config().await,
            tcp_cfg(8443, "127.0.0.1:5000")
        );

        // A file holding a `Foreground` block (written by another build) loads without it: no
        // session of this process owns it (Go `serve.go:1843-1846`).
        let mut stale = tcp_cfg(8443, "127.0.0.1:5000");
        stale
            .foreground
            .insert("0123456789abcdef".into(), tcp_cfg(9000, "127.0.0.1:6000"));
        std::fs::write(
            crate::ipn::serve::config_path(&dir, "default"),
            serde_json::to_vec(&stale).unwrap(),
        )
        .unwrap();
        // Check the loader itself too. Backend::serve_config replaces the field with live sessions.
        assert_eq!(
            crate::ipn::serve::load(&dir, "default").await,
            tcp_cfg(8443, "127.0.0.1:5000")
        );
        let restarted = Backend::load(&dir).await.unwrap();
        assert_eq!(
            restarted.serve_config().await,
            tcp_cfg(8443, "127.0.0.1:5000")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_write_that_drops_a_session_ends_that_sessions_watch() {
        // Go `serve.go:410-425`: `serve reset` (an empty config) cancels the watch of every
        // foreground session it removed, so the foreground CLI stops instead of claiming a serve
        // that is gone.
        let (dir, backend) = fg_backend("reset").await;
        let (mut conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        set_cfg(&backend, crate::localapi::ServeConfig::default())
            .await
            .unwrap();
        let mut buf = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conn.reader.read_line(&mut buf),
        )
        .await
        .expect("the watch ends")
        .unwrap();
        assert_eq!(n, 0, "EOF, not another frame: {buf:?}");
        conn.hang_up().await;
        assert_eq!(
            get_cfg(&backend).await,
            crate::localapi::ServeConfig::default()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Read the watch until it ends: EOF, not another frame.
    async fn assert_watch_ends(mut conn: FgConn) {
        let mut buf = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conn.reader.read_line(&mut buf),
        )
        .await
        .expect("the watch ends")
        .unwrap();
        assert_eq!(n, 0, "EOF, not another frame: {buf:?}");
        conn.hang_up().await;
    }

    #[tokio::test]
    async fn a_profile_switch_ends_foreground_serves_for_good() {
        // Go clears the serve config on every profile change (`ipn/ipnlocal/local.go:8883`), so a
        // foreground serve set on one profile neither stays live nor comes back on a later switch.
        let (dir, backend) = fg_backend("switch").await;
        let (conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        backend.lock().await.create_profile("work").await.unwrap();
        assert_watch_ends(conn).await;

        let mut be = backend.lock().await;
        be.switch_profile("default").await.unwrap();
        be.set_netmap_name_for_test("host.tail1.ts.net");
        assert!(be.serve_config().await.foreground.is_empty());
        drop(be);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_failed_profile_switch_keeps_the_foreground_serve() {
        // Go resets the serve config only after `SwitchToProfileByID` succeeded
        // (`ipn/ipnlocal/local.go:8810-8819`). A switch whose target prefs cannot be read leaves the
        // node on its profile, so the foreground serve and its watch must survive it.
        let (dir, backend) = fg_backend("switch-fails").await;
        let (mut conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        // A directory where the target's prefs file belongs: reading it fails.
        std::fs::create_dir_all(dir.join("profiles").join("work").join("prefs.json")).unwrap();
        assert!(
            backend.lock().await.create_profile("work").await.is_err(),
            "the target's prefs cannot be loaded"
        );

        let mut buf = String::new();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(300),
                conn.reader.read_line(&mut buf),
            )
            .await
            .is_err(),
            "the foreground watch must stay open: {buf:?}"
        );
        let mut be = backend.lock().await;
        be.set_netmap_name_for_test("host.tail1.ts.net");
        assert_eq!(fg_ids(&be.serve_config().await), [id.as_str()]);
        drop(be);
        conn.hang_up().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_logout_ends_foreground_serves_for_good() {
        // Go's `Logout` ends in `resetForProfileChangeLocked`, which clears the serve config, so the
        // next login on this profile does not re-arm the old login's foreground serve.
        let (dir, backend) = fg_backend("logout").await;
        let (conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        backend
            .lock()
            .await
            .logout(alwayson::Actor::Operator { reason: None })
            .await
            .unwrap();
        assert_watch_ends(conn).await;

        let mut be = backend.lock().await;
        be.set_netmap_name_for_test("host.tail2.ts.net");
        assert!(be.serve_config().await.foreground.is_empty());
        drop(be);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_empty_profile_reset_ends_foreground_serves_for_good() {
        // `tnet login` on a profile that never logged in resets it in place (Go
        // `SwitchToProfile` with `defaultPrefs`), a profile change like any other.
        let (dir, backend) = fg_backend("reset-profile").await;
        std::fs::write(dir.join("prefs.json"), br#"{"hostname":"unfinished"}"#).unwrap();
        let mut be = Backend::load(&dir).await.unwrap();
        be.set_netmap_name_for_test("host.tail1.ts.net");
        *backend.lock().await = be;
        let (conn, id) = fg_session(&backend).await;
        add_fg(&backend, &id, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        assert!(matches!(
            backend
                .lock()
                .await
                .switch_to_empty_profile()
                .await
                .unwrap(),
            crate::ipn::SwitchOutcome::Switched { .. }
        ));
        assert_watch_ends(conn).await;

        let mut be = backend.lock().await;
        be.set_netmap_name_for_test("host.tail1.ts.net");
        assert!(be.serve_config().await.foreground.is_empty());
        drop(be);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn foreground_serves_follow_gos_port_and_session_rules() {
        let (dir, backend) = fg_backend("rules").await;
        set_cfg(&backend, tcp_cfg(8443, "127.0.0.1:5000"))
            .await
            .unwrap();
        let (a, id_a) = fg_session(&backend).await;
        // Go `validateServeConfigUpdate`: a new foreground session may not take a busy port …
        assert_eq!(
            add_fg(&backend, &id_a, tcp_cfg(8443, "127.0.0.1:6000")).await,
            Err("listener already exists for port 8443".to_string())
        );
        add_fg(&backend, &id_a, tcp_cfg(9000, "127.0.0.1:6000"))
            .await
            .unwrap();
        // … and a background write may not land on a foreground port.
        let mut onto_fg = get_cfg(&backend).await;
        crate::ipn::serve::set_tcp_forward(&mut onto_fg, 9000, "127.0.0.1:7000".into());
        assert_eq!(
            set_cfg(&backend, onto_fg).await,
            Err("foreground listener already exists for port 9000".to_string())
        );
        // Go checks the submitted config before pruning stale ids (serve.go:385,1843-1846).
        assert_eq!(
            add_fg(&backend, "stale", tcp_cfg(9000, "127.0.0.1:6100")).await,
            Err("listener already exists for port 9000".to_string())
        );
        // A foreground entry under an id no live watch owns is dropped, never stored, since
        // nothing would ever remove it (Go `serve.go:1843-1846`).
        add_fg(
            &backend,
            "ffffffffffffffff",
            tcp_cfg(9100, "127.0.0.1:6100"),
        )
        .await
        .unwrap();
        assert_eq!(fg_ids(&get_cfg(&backend).await), [id_a.as_str()]);
        a.hang_up().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The whole contract at the wire, with no type from this change: a foreground serve keyed on
    /// a watch's session id is installed, and is gone once that client's socket closes without any
    /// signal handler running (Go `ipn/ipnlocal/local.go:4057`, `serve.go:445-456`).
    #[tokio::test]
    async fn wire_a_killed_foreground_client_leaves_no_serve_behind() {
        let dir = std::env::temp_dir().join(format!("tailnetd-fg-wire-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = Backend::load(&dir).await.unwrap();
        be.set_netmap_name_for_test("host.tail1.ts.net");
        let backend = Arc::new(Mutex::new(be));
        let conn = |backend: &Arc<Mutex<Backend>>| {
            let (client, server) = UnixStream::pair().unwrap();
            let task = tokio::spawn(handle_conn(
                server,
                Access::ReadWrite,
                None,
                backend.clone(),
                Arc::new(ConnPool::new(8, 0)),
                Arc::new(Notify::new()),
            ));
            let (read, write) = client.into_split();
            (BufReader::new(read), write, task)
        };
        async fn line(
            reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
        ) -> serde_json::Value {
            let mut buf = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_line(&mut buf),
            )
            .await
            .expect("a line within 5s")
            .unwrap();
            serde_json::from_str(&buf).unwrap()
        }
        let one_shot = |request: serde_json::Value| {
            let (mut reader, mut write, _task) = conn(&backend);
            async move {
                write
                    .write_all(format!("{request}\n").as_bytes())
                    .await
                    .unwrap();
                line(&mut reader).await
            }
        };

        let (mut watch_reader, mut watch_write, watch_task) = conn(&backend);
        watch_write
            .write_all(b"{\"cmd\":\"watch\",\"initial_state\":true}\n")
            .await
            .unwrap();
        let first = line(&mut watch_reader).await;
        let id = first["session_id"]
            .as_str()
            .expect("a session id")
            .to_string();

        let set = one_shot(serde_json::json!({
            "cmd": "set_serve_config",
            "config": {"Foreground": {id.clone(): {"TCP": {"9000": {"TCPForward": "127.0.0.1:6000"}}}}},
        }))
        .await;
        assert_eq!(set["kind"], "ok", "{set}");
        let live = one_shot(serde_json::json!({"cmd": "get_serve_config"})).await;
        assert_eq!(
            live["Foreground"][&id]["TCP"]["9000"]["TCPForward"], "127.0.0.1:6000",
            "the daemon holds the foreground serve under the session id: {live}"
        );

        drop(watch_reader);
        drop(watch_write);
        tokio::time::timeout(std::time::Duration::from_secs(5), watch_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let after = one_shot(serde_json::json!({"cmd": "get_serve_config"})).await;
        assert!(
            after.get("Foreground").is_none(),
            "removed with the session: {after}"
        );
        assert!(
            after.get("TCP").is_none(),
            "and nothing else installed: {after}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Read one notify frame off `reader`, failing the test rather than hanging if none arrives.
    async fn next_notify_frame(
        reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    ) -> crate::localapi::NotifyView {
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_line(&mut line),
        )
        .await
        .expect("a notify frame within 5s")
        .expect("read a frame");
        match serde_json::from_str::<Response>(&line).expect("a Response line") {
            Response::Notify(view) => view,
            other => panic!("expected a notify frame, got {other:?}"),
        }
    }

    /// Go's `NotifyInitialSuggestedExitNode` only asks for the first notify to carry the suggestion;
    /// a later change goes out with `sendToLocked(..., allClients)`, and no mask strips it. So a watch
    /// that subscribed for prefs alone still hears the suggestion move — including it going away,
    /// which Go sends as an empty id.
    #[tokio::test]
    async fn a_suggestion_change_reaches_a_watch_that_did_not_set_the_suggestion_bit() {
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-suggestion-watch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let backend = Arc::new(Mutex::new(
            Backend::load(&dir).await.expect("load an empty state dir"),
        ));

        let (client, server) = UnixStream::pair().expect("UnixStream::pair");
        let (_server_read, mut write_half) = server.into_split();
        let (client_read, _client_write) = client.into_split();
        let mut reader = BufReader::new(client_read);

        let stream_backend = Arc::clone(&backend);
        let stream = tokio::spawn(async move {
            // A prefs-only masked watch: every other bit, `suggested_exit_node` included, unset.
            stream_notify(
                &mut write_half,
                &stream_backend,
                NotifySession::new(false).unwrap(),
                false,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                EngineFeeds::default(),
                None,
            )
            .await
        });

        // The prefs front-load comes first; after it the watch is subscribed and parked (no device).
        let first = next_notify_frame(&mut reader).await;
        assert!(first.prefs.is_some(), "the prefs front-load: {first:?}");
        assert_eq!(first.suggested_exit_node, None);

        let pick = Response::ExitNodeSuggestion {
            suggestion: Some(crate::localapi::ExitNodeSuggestionView {
                id: "nodeid-a".to_string(),
                name: "berlin".to_string(),
            }),
        };
        assert!(backend.lock().await.publish_suggested_exit_node(&pick));
        let frame = next_notify_frame(&mut reader).await;
        assert_eq!(frame.suggested_exit_node.as_deref(), Some("nodeid-a"));

        // No eligible candidate any more: Go sends `SuggestedExitNode: ""`, and so does this.
        let none = Response::ExitNodeSuggestion { suggestion: None };
        assert!(backend.lock().await.publish_suggested_exit_node(&none));
        let frame = next_notify_frame(&mut reader).await;
        assert_eq!(
            frame.suggested_exit_node.as_deref(),
            Some(""),
            "the cleared suggestion must reach the wire as an empty id, not be dropped"
        );

        stream.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A down node's backend (no device, no engine) over a fresh state dir, shared the way the
    /// server shares it.
    async fn down_backend(tag: &str) -> (Arc<Mutex<Backend>>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-server-suggest-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let backend = Backend::load(&dir).await.expect("load an empty state dir");
        (Arc::new(Mutex::new(backend)), dir)
    }

    fn suggestion(id: &str) -> Response {
        Response::ExitNodeSuggestion {
            suggestion: Some(crate::localapi::ExitNodeSuggestionView {
                id: id.to_string(),
                name: "berlin".to_string(),
            }),
        }
    }

    /// With no device there is nothing to compute from (Go's `ErrNoPreferredDERP`), so the
    /// front-load is absent: the remembered pick is not sent in place of a fresh answer. The watch
    /// still hears the next change.
    #[tokio::test]
    async fn no_device_means_no_suggestion_front_load_even_with_a_remembered_pick() {
        let (backend, dir) = down_backend("nodevice").await;
        assert!(
            backend
                .lock()
                .await
                .publish_suggested_exit_node(&suggestion("nodeid-old"))
        );

        let (client, server) = UnixStream::pair().expect("UnixStream::pair");
        let (_server_read, mut write_half) = server.into_split();
        let (client_read, _client_write) = client.into_split();
        let mut reader = BufReader::new(client_read);

        let stream_backend = Arc::clone(&backend);
        let stream = tokio::spawn(async move {
            // The suggestion bit, plus prefs so that a first frame says the watch has subscribed.
            stream_notify(
                &mut write_half,
                &stream_backend,
                NotifySession::new(false).unwrap(),
                false,
                false,
                true,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                EngineFeeds::default(),
                None,
            )
            .await
        });

        let first = next_notify_frame(&mut reader).await;
        assert!(first.prefs.is_some(), "the prefs front-load: {first:?}");
        assert_eq!(first.suggested_exit_node, None);

        // The frames are written in order, so a front-load of the remembered pick would arrive
        // ahead of this change. The next frame being the change shows none was sent.
        assert!(
            backend
                .lock()
                .await
                .publish_suggested_exit_node(&suggestion("nodeid-new"))
        );
        let next = next_notify_frame(&mut reader).await;
        assert_eq!(
            next.suggested_exit_node.as_deref(),
            Some("nodeid-new"),
            "a failed computation carries no SuggestedExitNode, and the cell is not a substitute"
        );

        stream.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Drive [`emit_suggestion_front_load`] over a socket pair and collect the id of every frame it
    /// wrote.
    async fn run_front_load(
        response: &Response,
        rx: &mut tokio::sync::watch::Receiver<String>,
    ) -> Vec<Option<String>> {
        let (client, server) = UnixStream::pair().expect("UnixStream::pair");
        let (server_read, mut write_half) = server.into_split();
        let (client_read, _client_write) = client.into_split();
        let mut reader = BufReader::new(client_read);
        let mut session = NotifySession::new(false).expect("mint a session");
        emit_suggestion_front_load(&mut write_half, &mut session, response, rx)
            .await
            .expect("write the front-load");
        // Close the server end so the frames are followed by EOF.
        drop((server_read, write_half));
        let mut frames = Vec::new();
        loop {
            let mut line = String::new();
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_line(&mut line),
            )
            .await
            .expect("a frame or EOF within 5s")
            .expect("read a frame");
            if read == 0 {
                return frames;
            }
            match serde_json::from_str::<Response>(&line).expect("a Response line") {
                Response::Notify(view) => frames.push(view.suggested_exit_node),
                other => panic!("expected a notify frame, got {other:?}"),
            }
        }
    }

    /// The front-load carries the computation's own answer, and marks its own push seen so it is
    /// not delivered twice.
    #[tokio::test]
    async fn the_front_load_sends_the_computed_answer_once() {
        let (backend, dir) = down_backend("frontload").await;
        let be = backend.lock().await;
        let mut rx = be.watch_suggested_exit_node();

        // What the watch session does around `Backend::front_load_suggested_exit_node`: compute, then
        // publish.
        let response = suggestion("nodeid-a");
        assert!(be.publish_suggested_exit_node(&response));
        assert_eq!(
            run_front_load(&response, &mut rx).await,
            [Some("nodeid-a".to_string())]
        );
        assert!(
            !rx.has_changed().unwrap(),
            "the computation's own push must not come round again as a second frame"
        );

        // No eligible candidate is a nil error in Go: the front-load carries the empty id.
        let empty = Response::ExitNodeSuggestion { suggestion: None };
        assert!(be.publish_suggested_exit_node(&empty));
        assert_eq!(run_front_load(&empty, &mut rx).await, [Some(String::new())]);
        assert!(!rx.has_changed().unwrap());

        // An engine error sends nothing, and a push that is pending stays pending for the select.
        assert!(be.publish_suggested_exit_node(&suggestion("nodeid-b")));
        let failed = Response::Error {
            message: "exit-node suggest failed: NoPreferredDerp".to_string(),
        };
        assert!(run_front_load(&failed, &mut rx).await.is_empty());
        assert!(rx.has_changed().unwrap());
        drop(be);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A recompute that publishes a newer pick between this watch's computation and the front-load
    /// must not be swallowed: the watcher is sent its computed answer and then the newer one.
    #[tokio::test]
    async fn a_pick_published_behind_the_front_load_is_not_swallowed() {
        let (backend, dir) = down_backend("race").await;
        let be = backend.lock().await;
        let mut rx = be.watch_suggested_exit_node();

        let computed = suggestion("nodeid-a");
        assert!(be.publish_suggested_exit_node(&computed));
        // The recompute task, on a netmap that arrived in between.
        assert!(be.publish_suggested_exit_node(&suggestion("nodeid-b")));

        assert_eq!(
            run_front_load(&computed, &mut rx).await,
            [Some("nodeid-a".to_string()), Some("nodeid-b".to_string())],
            "the watcher must end up holding what the cell holds"
        );
        assert!(
            !rx.has_changed().unwrap(),
            "and not be sent it a third time"
        );
        drop(be);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Drive `read_capped_line` with `input`: write the bytes into one end of a `UnixStream` pair
    /// (off-task so a write larger than the socket buffer cannot deadlock against the reader), drop
    /// the writer so EOF is observable, then read exactly one line from the other end's read half.
    ///
    /// `read_capped_line`'s reader parameter is the *concrete* `BufReader<OwnedReadHalf>` the server
    /// uses (not a generic `AsyncBufRead`), so it can only be exercised over a real `UnixStream` —
    /// an in-memory `Cursor` would not typecheck. This mirrors the integration harness in
    /// `tests/localapi_loop.rs`, which also drives the server over a real `UnixStream`.
    async fn read_one(input: Vec<u8>) -> (LineResult, Vec<u8>) {
        let (client, server) = UnixStream::pair().expect("UnixStream::pair");
        // Writer side: push all bytes, then drop to signal EOF. Spawned so a >socket-buffer write
        // (the over-cap case sends 64KiB+) never blocks waiting for the reader to drain.
        let writer = tokio::spawn(async move {
            let (_r, mut w) = client.into_split();
            w.write_all(&input).await.expect("write input");
            w.flush().await.expect("flush input");
            // `w`/`client` dropped here → the read half observes EOF after the buffered bytes.
        });

        let (read_half, _write_half) = server.into_split();
        let mut reader = BufReader::new(read_half);
        let mut out = Vec::new();
        let result = read_capped_line(&mut reader, &mut out)
            .await
            .expect("read_capped_line");
        writer.await.expect("writer task");
        (result, out)
    }

    /// A `debug portmap` run must not outlive the client that asked for it. When the connection
    /// breaks mid-run every write fails and the pump returns early — at which point it has to
    /// *cancel* the run, because dropping a `JoinHandle` only detaches the task and it would keep
    /// probing (and holding its UDP socket) for the whole client-chosen `--duration`, which is
    /// unbounded.
    #[tokio::test]
    async fn portmap_run_is_cancelled_when_the_client_hangs_up() {
        let (client, server) = UnixStream::pair().expect("UnixStream::pair");
        // The operator hit ^C: the reading end is gone before the first line goes out, so every
        // write below fails with EPIPE.
        drop(client);
        let (_read_half, mut write_half) = server.into_split();

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        // Stand in for a long run: `tnet debug portmap --duration 1h` is a legal request, and this
        // task never finishes on its own inside the test's patience.
        let run = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            Ok(())
        });
        let cancelled = run.abort_handle();
        tx.send("gw=192.0.2.1; self=192.0.2.2".to_string())
            .expect("queue the run's first log line");

        let err = pump_debug_portmap(&mut write_half, &mut rx, run)
            .await
            .expect_err("writing to a hung-up client must fail");
        // It failed on the write itself — the peer is gone, so the send never blocks — and not by
        // sitting in `write_response`'s stalled-client timeout.
        let err = format!("{err:#}");
        assert!(
            !err.contains("timed out"),
            "a hung-up client fails the write immediately, not by timeout: {err}"
        );

        // The abort lands the next time the runtime polls the task, so allow a bounded moment for
        // it — but only a moment: without the cancellation this never becomes true.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !cancelled.is_finished() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the run must be cancelled when the client hangs up, not left detached");
    }

    #[tokio::test]
    async fn read_capped_line_returns_under_cap_line() {
        // An under-cap line ending in '\n' yields `Line`, with the trailing '\n' stripped.
        let (result, out) = read_one(b"hello\n".to_vec()).await;
        assert!(matches!(result, LineResult::Line), "expected Line");
        assert_eq!(
            out, b"hello",
            "trailing newline must be stripped, not stored"
        );
    }

    #[tokio::test]
    async fn read_capped_line_allows_exactly_max_bytes() {
        // The cap is INCLUSIVE: a line of exactly MAX_LINE_BYTES (plus its '\n') is still accepted.
        // This pins the load-bearing strict `>` boundary the function documents.
        let mut input = vec![b'a'; MAX_LINE_BYTES];
        input.push(b'\n');
        let (result, out) = read_one(input).await;
        assert!(
            matches!(result, LineResult::Line),
            "a line of exactly MAX_LINE_BYTES must be allowed (inclusive cap)"
        );
        assert_eq!(out.len(), MAX_LINE_BYTES);
    }

    #[tokio::test]
    async fn read_capped_line_refuses_over_cap_line() {
        // A newline-less line exceeding MAX_LINE_BYTES is refused with `TooLong` (the DoS guard:
        // a single connection must not be able to grow the read buffer without bound).
        let input = vec![b'a'; MAX_LINE_BYTES + 1];
        let (result, _out) = read_one(input).await;
        assert!(
            matches!(result, LineResult::TooLong),
            "a line over MAX_LINE_BYTES must be refused as TooLong"
        );
    }

    #[tokio::test]
    async fn read_capped_line_reports_clean_eof() {
        // A peer that closes without sending anything is a clean EOF, not an error or a line.
        let (result, out) = read_one(Vec::new()).await;
        assert!(matches!(result, LineResult::Eof), "empty stream is Eof");
        assert!(out.is_empty());
    }

    #[test]
    fn os_uses_peer_creds_matches_go_safesocket() {
        // Mirrors Go `safesocket.GOOSUsesPeerCreds` (`safesocket/safesocket.go:155-161`), with
        // Rust's `"macos"` for Go's `"darwin"`.
        for os in ["linux", "macos", "freebsd", "solaris", "illumos"] {
            assert!(os_uses_peer_creds(os), "{os} must use peer creds");
        }
        for os in ["windows", "openbsd", "netbsd", "android", "ios"] {
            assert!(!os_uses_peer_creds(os), "{os} must not use peer creds");
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_permissions_follow_peer_cred_support() {
        // Mirrors Go `socketPermissionsForOS` (`safesocket/unixsocket.go:85-91`).
        assert_eq!(socket_permissions(true), 0o666);
        assert_eq!(socket_permissions(false), 0o600);
    }

    #[cfg(unix)]
    fn unique_socket_test_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "tailnetd-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepare_socket_dir_preserves_existing_0700_state_dir() {
        use std::os::unix::fs::PermissionsExt;

        // A pre-existing 0700 directory (e.g. the state dir holding unencrypted keys) must NEVER be
        // loosened when `serve` prepares the socket dir (`safesocket/unixsocket.go:48`).
        let dir = unique_socket_test_dir("preserve0700");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        prepare_socket_dir(&dir, 0o666)
            .await
            .expect("prepare_socket_dir");

        let mode = std::fs::metadata(&dir)
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode, 0o700, "existing 0700 state dir must stay 0700");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepare_socket_dir_preserves_existing_0755_run_dir() {
        use std::os::unix::fs::PermissionsExt;

        // A pre-existing 0755 run directory (e.g. `/run/tailnetd`) must NOT be tightened to 0700,
        // so non-root callers can traverse to the 0666 socket (`safesocket/unixsocket.go:48`).
        let dir = unique_socket_test_dir("preserve0755");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");

        prepare_socket_dir(&dir, 0o666)
            .await
            .expect("prepare_socket_dir");

        let mode = std::fs::metadata(&dir)
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode, 0o755, "existing 0755 run dir must stay 0755");
    }

    /// The `0755` widening applies to the directory itself, never through a symlink swapped in
    /// for it: the symlink's target keeps its mode.
    #[cfg(unix)]
    #[test]
    fn open_new_socket_dir_if_restricted_never_follows_a_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let base = unique_socket_test_dir("widenlink");
        let _ = std::fs::remove_dir_all(&base);
        let target = base.join("private");
        std::fs::create_dir_all(&target).expect("create target dir");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        let link = base.join("run");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        open_new_socket_dir_if_restricted(&link, 0o666);
        let mode = std::fs::metadata(&target)
            .expect("stat target")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(mode, 0o700, "a symlink's target must never be widened");
    }

    /// Only the daemon's own directory is widened, and what fails says why.
    #[cfg(unix)]
    #[test]
    fn widen_new_socket_dir_refuses_what_is_not_the_daemons() {
        let base = unique_socket_test_dir("widenerr");
        std::fs::create_dir_all(&base).expect("create base");
        std::fs::write(base.join("file"), b"").expect("write file");
        std::os::unix::fs::symlink(&base, base.join("link")).expect("symlink");
        let error = |dir: &Path| format!("{:#}", widen_new_socket_dir(dir).unwrap_err());
        let link = error(&base.join("link"));
        let file = error(&base.join("file"));
        let absent = error(&base.join("absent"));
        let _ = std::fs::remove_dir_all(&base);

        assert!(link.starts_with("opening the new socket dir: "), "{link}");
        for (error, code) in [(file, libc::ENOTDIR), (absent, libc::ENOENT)] {
            let why = std::io::Error::from_raw_os_error(code);
            assert_eq!(error, format!("opening the new socket dir: {why}"));
        }
        if auth::current_euid() != 0 {
            let of_root = error(Path::new("/usr"));
            assert!(of_root.contains("not owned by the daemon"), "{of_root}");
        }
    }

    /// A directory that lets in anyone else had its mode chosen, so it stays.
    #[cfg(unix)]
    #[test]
    fn widen_new_socket_dir_keeps_a_mode_that_lets_others_in() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_socket_test_dir("widenkeep");
        std::fs::create_dir_all(&dir).expect("create dir");
        let after = [0o710, 0o701].map(|mode| {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).expect("chmod");
            widen_new_socket_dir(&dir).expect("widen");
            std::fs::metadata(&dir).expect("stat").permissions().mode() & 0o777
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(after, [0o710, 0o701]);
    }

    /// The errors of the system stay `io::Error`s with their code.
    #[cfg(unix)]
    #[tokio::test]
    async fn chmod_and_unlink_of_a_missing_socket_say_so() {
        let dir = unique_socket_test_dir("nosock");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .expect("chmod 0700");
        let absent = dir.join("s");
        let in_no_dir = dir.join("absent").join("s");
        let errors = [
            chmod_socket_inode(&absent, 0o666, None).await.unwrap_err(),
            chmod_socket_inode(&in_no_dir, 0o666, None)
                .await
                .unwrap_err(),
            unlink_bound_socket(&absent, (0, 0)).unwrap_err(),
            unlink_bound_socket(&in_no_dir, (0, 0)).unwrap_err(),
        ];
        let _ = std::fs::remove_dir_all(&dir);
        for e in errors {
            let os = e.downcast_ref::<std::io::Error>();
            let code = os.and_then(std::io::Error::raw_os_error);
            assert_eq!(code, Some(libc::ENOENT), "{e:#}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_new_socket_dir_if_restricted_rescues_0700_only_for_0666_socket() {
        use std::os::unix::fs::PermissionsExt;

        // Mirrors Go `safesocket/unixsocket.go:57-63`: when a newly created dir has `mode & 0077 == 0`
        // (e.g. from umask 0077), open it to 0755 for a 0666 socket, and leave it 0700 for a 0600 socket.
        let dir_666 = unique_socket_test_dir("rescue666");
        let _ = std::fs::remove_dir_all(&dir_666);
        std::fs::create_dir_all(&dir_666).expect("create temp dir");
        std::fs::set_permissions(&dir_666, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        open_new_socket_dir_if_restricted(&dir_666, 0o666);
        let mode_666 = std::fs::metadata(&dir_666)
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&dir_666);
        assert_eq!(
            mode_666, 0o755,
            "new 0700 dir for 0666 socket must open to 0755"
        );

        let dir_600 = unique_socket_test_dir("keep600");
        let _ = std::fs::remove_dir_all(&dir_600);
        std::fs::create_dir_all(&dir_600).expect("create temp dir");
        std::fs::set_permissions(&dir_600, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        open_new_socket_dir_if_restricted(&dir_600, 0o600);
        let mode_600 = std::fs::metadata(&dir_600)
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&dir_600);
        assert_eq!(
            mode_600, 0o700,
            "new 0700 dir for 0600 socket must stay 0700"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn chmod_socket_inode_refuses_a_symlink_swapped_in_after_bind() {
        use std::os::unix::fs::PermissionsExt;

        // Someone who can write the socket directory replaces the socket with a symlink to a file
        // they want opened up. `chmod` follows symlinks, so the daemon must check with `lstat` first
        // and leave the target alone.
        // Short path: macOS caps a Unix socket path at 104 bytes, and the temp dir is long.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/ts-cs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let target = dir.join("secret");
        std::fs::write(&target, b"x").expect("write target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let sock = dir.join("tailnetd.sock");
        std::os::unix::fs::symlink(&target, &sock).expect("symlink");

        let err = chmod_socket_inode(&sock, 0o666, None).await.unwrap_err();
        let target_mode = std::fs::metadata(&target)
            .expect("stat target")
            .permissions()
            .mode()
            & 0o777;

        // A real socket at the same path is chmodded.
        std::fs::remove_file(&sock).expect("remove symlink");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        let bound_id = bound_socket_id(&sock).await;
        chmod_socket_inode(&sock, 0o666, bound_id)
            .await
            .expect("chmod own socket");
        let sock_mode = std::fs::metadata(&sock)
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            err.to_string().contains("refusing to chmod"),
            "a swapped-in symlink must be refused, got: {err:#}"
        );
        assert_eq!(target_mode, 0o600, "the symlink target must keep its mode");
        assert_eq!(sock_mode, 0o666, "the daemon's own socket must be chmodded");
    }

    /// Runs only as the child of `new_socket_dir_is_0755_under_a_permissive_umask`, which sets the
    /// environment variable: it clears the umask (process-wide, hence the separate process) and
    /// creates a nested socket directory.
    #[cfg(unix)]
    #[tokio::test]
    async fn new_socket_dir_umask_child() {
        let Some(dir) = std::env::var_os("TAILNETD_TEST_UMASK0_DIR") else {
            return;
        };
        // For the whole process, which exists only for this test.
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0));
        prepare_socket_dir(std::path::Path::new(&dir), 0o666)
            .await
            .expect("prepare_socket_dir");
    }

    #[cfg(unix)]
    #[test]
    fn new_socket_dir_is_0755_under_a_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;

        // Go creates a missing socket directory with `os.MkdirAll(sockDir, 0755)`
        // (`safesocket/unixsocket.go:49`). With umask 0, `create_dir_all` would make it 0777, and
        // any local user could then replace the 0666 socket inside it.
        let base = unique_socket_test_dir("umask0");
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("run").join("tailnetd");
        let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "server::tests::new_socket_dir_umask_child",
                "--test-threads=1",
            ])
            .env("TAILNETD_TEST_UMASK0_DIR", &dir)
            .status()
            .expect("run child test");
        let modes: Vec<u32> = [base.join("run"), dir.clone()]
            .iter()
            .map(|d| {
                std::fs::metadata(d)
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0)
            })
            .collect();
        let _ = std::fs::remove_dir_all(&base);
        assert!(status.success(), "child test failed");
        assert_eq!(
            modes,
            vec![0o755, 0o755],
            "every created directory must be 0755"
        );
    }

    /// Runs [`serve_sets_socket_inode_permissions_like_go_child`] in a child process under umask
    /// `0022`. The new run dir's mode depends on the umask (a `0027` umask leaves it `0750`, which
    /// the production rule rightly keeps), so the inherited one must not decide the result.
    #[cfg(unix)]
    #[test]
    fn serve_sets_socket_inode_permissions_like_go() {
        let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "server::tests::serve_sets_socket_inode_permissions_like_go_child",
                "--test-threads=1",
            ])
            .env("TAILNETD_TEST_SOCKMODE_CHILD", "1")
            .status()
            .expect("run child test");
        assert!(status.success(), "child test failed");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_sets_socket_inode_permissions_like_go_child() {
        use std::os::unix::fs::PermissionsExt;

        if std::env::var_os("TAILNETD_TEST_SOCKMODE_CHILD").is_none() {
            return;
        }
        // For the whole process, which exists only for this test.
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));

        // Keep the socket path short: macOS limits Unix domain socket paths to 104 bytes, and
        // `std::env::temp_dir()` (`/var/folders/...`) plus a nanosecond suffix can exceed it.
        let base = std::path::PathBuf::from(format!(
            "/tmp/ts-sp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let run_dir = base.join("run");
        let sock_path = run_dir.join("tailnetd.sock");
        let state_dir = base.join("state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod state dir 0700");

        let backend = Arc::new(Mutex::new(
            Backend::load(&state_dir).await.expect("load backend"),
        ));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let sock_for_server = sock_path.clone();
        let server = tokio::spawn(async move {
            serve(&sock_for_server, backend, async {
                let _ = rx.await;
            })
            .await
        });

        // Wait until `serve` answers a `Version` request (guaranteeing `chmod_socket_inode`
        // completed and the accept loop is live) before sampling the socket and directory modes.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "server did not answer Version before deadline"
            );
            if let Ok(mut client) = UnixStream::connect(&sock_path).await {
                let mut req = serde_json::to_vec(&Request::Version).expect("encode Version");
                req.push(b'\n');
                if client.write_all(&req).await.is_ok() {
                    let mut reader = BufReader::new(client);
                    let mut resp_line = String::new();
                    if reader.read_line(&mut resp_line).await.is_ok()
                        && matches!(
                            serde_json::from_str::<Response>(resp_line.trim()),
                            Ok(Response::Version { .. })
                        )
                    {
                        break;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let sock_mode = std::fs::metadata(&sock_path)
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        let dir_mode = std::fs::metadata(&run_dir)
            .expect("stat run dir")
            .permissions()
            .mode()
            & 0o777;

        let _ = tx.send(());
        server.await.expect("join server").expect("serve ok");
        let _ = std::fs::remove_dir_all(&base);

        let expected_sock = socket_permissions(platform_uses_peer_creds());
        assert_eq!(
            sock_mode, expected_sock,
            "socket inode mode must match Go socketPermissionsForOS ({expected_sock:04o})"
        );
        if expected_sock == 0o666 {
            assert_eq!(
                dir_mode & 0o055,
                0o055,
                "newly created run dir for 0666 socket must be traversable by group/other"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn new_socket_dir_umask077_child() {
        let Some(dir) = std::env::var_os("TAILNETD_TEST_UMASK077_DIR") else {
            return;
        };
        // For the whole process, which exists only for this test.
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
        prepare_socket_dir(std::path::Path::new(&dir), 0o666)
            .await
            .expect("prepare_socket_dir");
    }

    #[cfg(unix)]
    #[test]
    fn new_socket_dir_ancestors_are_0755_under_restrictive_umask() {
        use std::os::unix::fs::PermissionsExt;

        let base = unique_socket_test_dir("umask077");
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("parent").join("leaf");
        let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "server::tests::new_socket_dir_umask077_child",
                "--test-threads=1",
            ])
            .env("TAILNETD_TEST_UMASK077_DIR", &dir)
            .status()
            .expect("run child test");
        let modes: Vec<u32> = [base.join("parent"), dir.clone()]
            .iter()
            .map(|d| {
                std::fs::metadata(d)
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0)
            })
            .collect();
        let _ = std::fs::remove_dir_all(&base);
        assert!(status.success(), "child test failed");
        assert_eq!(
            modes,
            vec![0o755, 0o755],
            "every newly created ancestor and leaf must be 0755 under umask 0077"
        );
    }

    #[cfg(unix)]
    #[test]
    fn create_socket_dir_unix_preserves_concurrently_created_0700_dir() {
        use std::os::unix::fs::PermissionsExt;

        let base = unique_socket_test_dir("race0700");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create base");
        let dir = base.join("existing");
        std::fs::create_dir(&dir).expect("create existing dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        // Simulates another process creating `dir` as 0700 after `prepare_socket_dir`'s initial
        // `NotFound` check: `AlreadyExists` must preserve the 0700 mode.
        create_socket_dir_unix(&dir, 0o666).expect("create_socket_dir_unix");
        let mode = std::fs::metadata(&dir)
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(mode, 0o700, "pre-existing 0700 dir must not be chmodded");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cleanup_bound_socket_removes_bound_inode_and_spares_replacement() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/ts-cl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        {
            // A dir only the daemon can change, whatever the umask made of it.
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
        }
        let sock = dir.join("tailnetd.sock");

        // Case 1: pathname still points to the bound socket -> removed.
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        let bound_id = bound_socket_id(&sock).await;
        drop(listener);
        cleanup_bound_socket(&sock, bound_id).await;
        assert!(!sock.exists(), "bound socket must be unlinked on failure");

        // Case 2: pathname was replaced by another file -> NOT removed.
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind 2");
        let bound_id = bound_socket_id(&sock).await;
        drop(listener);
        std::fs::remove_file(&sock).expect("remove original");
        std::fs::write(&sock, b"replacement").expect("write replacement");
        cleanup_bound_socket(&sock, bound_id).await;
        assert!(sock.exists(), "replacement pathname must NOT be unlinked");

        // The path is a link to the bound socket by now -> the link is not the daemon's to remove.
        std::fs::remove_file(&sock).expect("remove replacement");
        let moved = dir.join("moved.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind moved");
        let bound_id = bound_socket_id(&sock).await;
        drop(listener);
        std::fs::rename(&sock, &moved).expect("move the socket");
        std::os::unix::fs::symlink(&moved, &sock).expect("symlink");
        cleanup_bound_socket(&sock, bound_id).await;
        assert!(
            std::fs::symlink_metadata(&sock).is_ok(),
            "a link to the socket must NOT be unlinked"
        );

        // Case 3: the socket is still ours, but the dir lets other users swap entries between the
        // check and the unlink -> left in place.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::remove_file(&sock).expect("remove the link");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777))
                .expect("chmod 0777");
            let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind 3");
            let bound_id = bound_socket_id(&sock).await;
            drop(listener);
            cleanup_bound_socket(&sock, bound_id).await;
            assert!(
                std::fs::symlink_metadata(&sock).is_ok(),
                "a socket in a dir other users can write must be left in place"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A socket dir other users can write (macOS `/var/run` is `root:daemon 0775`) must not stop the
    /// daemon: where the chmod cannot be bound to the inode the `0666` socket keeps its bind-time mode,
    /// and a `0600` socket is refused. On Linux the chmod goes through `/proc/self/fd`, so it applies.
    #[cfg(unix)]
    #[tokio::test]
    async fn chmod_socket_inode_in_untrusted_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::path::PathBuf::from(format!(
            "/tmp/ts-ud-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).expect("chmod 0775");
        let sock = dir.join("tailnetd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        let bound_id = bound_socket_id(&sock).await;

        let wide = chmod_socket_inode(&sock, 0o666, bound_id).await;
        let mode = std::fs::metadata(&sock).expect("stat").permissions().mode() & 0o777;
        let narrow = chmod_socket_inode(&sock, 0o600, bound_id).await;
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(wide.is_ok(), "0666 socket must not fail: {wide:?}");
        if cfg!(target_os = "linux") {
            assert_eq!(mode, 0o666);
            assert!(narrow.is_ok(), "{narrow:?}");
        } else {
            assert_eq!(mode, 0o700, "bind-time mode must be kept");
            assert!(
                narrow.is_err(),
                "0600 socket in an untrusted dir must be refused"
            );
        }
    }

    /// A daemon-owned socket dir without read permission (`0300`) still lets the daemon set the
    /// socket mode: looking names up in a directory needs search permission only.
    #[cfg(unix)]
    #[tokio::test]
    async fn chmod_socket_inode_needs_no_read_permission_on_the_socket_dir() {
        use std::os::unix::fs::PermissionsExt;

        if auth::current_euid() == 0 {
            eprintln!("skipping: root bypasses directory permissions");
            return;
        }
        let dir = std::path::PathBuf::from(format!(
            "/tmp/ts-nr-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock = dir.join("tailnetd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        let bound_id = bound_socket_id(&sock).await;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).expect("chmod 0300");

        let result = chmod_socket_inode(&sock, 0o666, bound_id).await;
        let mode = std::fs::metadata(&sock).map(|m| m.permissions().mode() & 0o777);
        drop(listener);
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            result.is_ok(),
            "a 0300 socket dir must not stop the daemon: {result:?}"
        );
        assert_eq!(mode.expect("stat socket"), 0o666);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn chmod_socket_inode_refuses_mismatched_inode_id() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/ts-im-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock = dir.join("tailnetd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        let (dev, ino) = bound_socket_id(&sock).await.expect("bound id");
        let err = chmod_socket_inode(&sock, 0o666, Some((dev, ino.wrapping_add(1))))
            .await
            .unwrap_err();
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            err.to_string().contains("refusing to chmod"),
            "mismatched inode must be refused, got: {err:#}"
        );
    }

    #[tokio::test]
    async fn a_full_stream_budget_still_admits_root_and_the_daemon_owner() {
        let (backend, dir) = down_backend("stream-reserve").await;
        let pool = Arc::new(new_stream_pool());
        let general: Vec<_> = std::iter::from_fn(|| pool.try_acquire(false)).collect();
        assert_eq!(
            general.len(),
            MAX_STREAM_CONNECTIONS - RESERVED_PRIVILEGED_STREAMS,
            "an unprivileged peer fills only the general stream budget"
        );
        let req = Request::Nc {
            host: "peer".into(),
            port: 22,
        };
        let euid = auth::current_euid();
        let other = if euid == 0 { 1 } else { euid + 1 };
        let refused = grant_stream(
            ConnAuth::Fixed(Access::ReadWrite),
            Some(other),
            &backend,
            &req,
            &pool,
            async |_| (),
        )
        .await;
        assert!(
            matches!(refused, Err(StreamRefusal::AtCap)),
            "an unprivileged operator must not take a reserved stream permit"
        );
        let mut reserved = Vec::new();
        for uid in [0, euid] {
            let granted = grant_stream(
                ConnAuth::Fixed(Access::ReadWrite),
                Some(uid),
                &backend,
                &req,
                &pool,
                async |_| (),
            )
            .await;
            let Ok((permit, ())) = granted else {
                panic!("uid {uid} must get a reserved stream permit");
            };
            reserved.push(permit);
        }
        drop((general, reserved));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conn_pool_reserves_capacity_for_privileged_callers() {
        let pool = ConnPool::new(10, 3);
        let mut unpriv = Vec::new();
        for _ in 0..7 {
            unpriv.push(pool.try_acquire(false).expect("unprivileged slot"));
        }
        assert!(
            pool.try_acquire(false).is_none(),
            "unprivileged peers must not consume reserved slots"
        );
        let mut priv_permits = Vec::new();
        for _ in 0..3 {
            priv_permits.push(pool.try_acquire(true).expect("privileged reserved slot"));
        }
        assert!(
            pool.try_acquire(true).is_none(),
            "total pool cap must still be enforced"
        );
        drop(unpriv);
        drop(priv_permits);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn idle_connection_closes_after_read_timeout() {
        let dir = unique_socket_test_dir("idle-to");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create state dir");
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.expect("load backend")));
        let stream_limit = Arc::new(new_stream_pool());
        let stop_requested = Arc::new(Notify::new());

        let (server_stream, _client_stream) = UnixStream::pair().expect("unix stream pair");
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handle_conn_with_timeout(
                server_stream,
                Access::ReadOnly,
                Some(1000),
                backend,
                stream_limit,
                stop_requested,
                std::time::Duration::from_millis(50),
            ),
        )
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(result, Ok(Ok(()))),
            "idle connection must exit cleanly after read timeout, got: {result:?}"
        );
    }

    // ---------------------------------------------------------------------------------------
    // The `shutdown` refusal ladder (Go `serveShutdown`, `ipn/localapi/localapi.go`).
    // ---------------------------------------------------------------------------------------

    /// The rung that must come first. A caller that may not write is refused with
    /// [`ShutdownRefusal::AccessDenied`] **whatever the policy says** — the policy is not consulted,
    /// so the two refusals cannot be used to read the administrator's policy state off a socket the
    /// caller was never trusted with. Both policy values are driven here precisely because the bug
    /// this guards is invisible with only one of them: swapping the two checks still refuses an
    /// unauthorized caller, it just tells them which policy is in force on the way out.
    #[test]
    fn an_unauthorized_shutdown_is_refused_before_the_policy_is_read() {
        for allowed_by_policy in [false, true] {
            let reads = std::cell::Cell::new(0);
            assert_eq!(
                shutdown_verdict(Access::ReadOnly, || {
                    reads.set(reads.get() + 1);
                    allowed_by_policy
                }),
                Err(ShutdownRefusal::AccessDenied),
                "a read-only caller must get the access refusal with policy={allowed_by_policy}"
            );
            assert_eq!(
                reads.get(),
                0,
                "a read-only caller must not cause a policy read (policy={allowed_by_policy})"
            );
        }
        // An authorized writer does reach the policy, exactly once.
        let reads = std::cell::Cell::new(0);
        let _ = shutdown_verdict(Access::ReadWrite, || {
            reads.set(reads.get() + 1);
            true
        });
        assert_eq!(
            reads.get(),
            1,
            "an authorized writer must consult the policy"
        );
    }

    /// The second rung: write access is necessary and NOT sufficient. A caller that may issue
    /// `up`/`down` still cannot stop the daemon unless the administrator opted in — which is the
    /// whole shape of the key, an auditable power handed out on purpose rather than one that comes
    /// free with write access.
    #[test]
    fn a_writer_is_refused_until_the_policy_allows_it() {
        assert_eq!(
            shutdown_verdict(Access::ReadWrite, || false),
            Err(ShutdownRefusal::DeniedByPolicy),
            "write access alone must NOT be enough to stop the daemon"
        );
        assert_eq!(
            shutdown_verdict(Access::ReadWrite, || true),
            Ok(()),
            "write access AND the policy must together permit the shutdown"
        );
    }

    /// A write authorized through the active profile's operator grant and a profile switch never
    /// overlap: the switch waits for in-flight writes, and a write arriving during a switch waits
    /// for it. Writes do not wait for each other.
    #[tokio::test]
    async fn operator_writes_and_profile_switches_do_not_overlap() {
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!(
            "tailnetd-profile-hold-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.expect("load backend")));
        let operator = ConnAuth::Fixed(Access::ReadWrite);
        let down = || Request::Down { reason: None };
        let switch = || Request::SwitchProfile {
            target: "work".into(),
        };
        let shared = Arc::clone(&backend);
        let spawn_resolve = move |req: Request| {
            let backend = Arc::clone(&shared);
            tokio::spawn(async move {
                resolve_under_profile_hold(operator, Some(1000), &backend, &req).await
            })
        };

        let first = resolve_under_profile_hold(operator, Some(1000), &backend, &down())
            .await
            .hold;
        let second = tokio::time::timeout(Duration::from_secs(5), spawn_resolve(down()))
            .await
            .expect("a second write must not wait for the first")
            .expect("join")
            .hold;
        let switching = spawn_resolve(switch());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !switching.is_finished(),
            "a profile switch must wait for in-flight operator writes"
        );
        drop(first);
        drop(second);
        let switch_hold = tokio::time::timeout(Duration::from_secs(5), switching)
            .await
            .expect("the switch must proceed once the writes are done")
            .expect("join")
            .hold;

        let writing = spawn_resolve(down());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !writing.is_finished(),
            "an operator write must wait for an in-flight profile switch"
        );
        drop(switch_hold);
        tokio::time::timeout(Duration::from_secs(5), writing)
            .await
            .expect("the write must proceed once the switch is done")
            .expect("join");

        // Root and the daemon owner never take the gate for an ordinary write.
        let root = ConnAuth::Policy(AuthPolicy::with_owner_euid(0));
        let hold = resolve_under_profile_hold(root, Some(0), &backend, &down())
            .await
            .hold;
        assert!(
            hold.is_none(),
            "a root write must not hold the profile gate"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stalled account lookup for a non-owner `SwitchProfile` must not hold the exclusive
    /// profile gate: root's own profile switch must proceed immediately, and when the stalled
    /// lookup later returns it must re-resolve against the new active profile rather than reusing
    /// a stale grant.
    #[tokio::test]
    async fn stalled_non_owner_switch_lookup_does_not_block_root_profile_switch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let (backend, dir) = down_backend("stalled-lookup-profile-gate").await;
        {
            let mut be = backend.lock().await;
            be.begin_set(crate::ipn::SetOptions {
                operator: Some(Some("alice".into())),
                ..Default::default()
            })
            .await
            .expect("set operator");
        }
        let policy = ConnAuth::Policy(AuthPolicy::with_owner_euid(0));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_tx = Arc::new(tokio::sync::Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
        let calls = Arc::new(AtomicUsize::new(0));

        let non_owner = {
            let backend = Arc::clone(&backend);
            let entered_tx = Arc::clone(&entered_tx);
            let release_rx = Arc::clone(&release_rx);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                let req = Request::SwitchProfile {
                    target: "work".into(),
                };
                resolve_under_profile_hold_with(
                    policy,
                    Some(1000),
                    &backend,
                    &req,
                    move |_policy, _uid, op| {
                        let entered_tx = Arc::clone(&entered_tx);
                        let release_rx = Arc::clone(&release_rx);
                        let calls = Arc::clone(&calls);
                        async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                if let Some(tx) = entered_tx.lock().await.take() {
                                    let _ = tx.send(());
                                }
                                if let Some(rx) = release_rx.lock().await.take() {
                                    let _ = rx.await;
                                }
                            }
                            if op.as_deref() == Some("alice") {
                                (Access::ReadWrite, true)
                            } else {
                                (Access::ReadOnly, false)
                            }
                        }
                    },
                )
                .await
            })
        };

        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("non-owner lookup must start")
            .expect("entered");

        // While the non-owner's SwitchProfile lookup is stalled, root's SwitchProfile must acquire
        // the exclusive profile gate without waiting.
        let root_switch = Request::SwitchProfile {
            target: "root-target".into(),
        };
        let root_resolved = tokio::time::timeout(
            Duration::from_millis(500),
            resolve_under_profile_hold(policy, Some(0), &backend, &root_switch),
        )
        .await
        .expect("a stalled non-owner lookup must not block root's profile switch");
        assert!(root_resolved.access.can_write());
        assert!(root_resolved.hold.is_some());
        // Root changes the active profile's operator while holding the exclusive gate.
        {
            let mut be = backend.lock().await;
            be.begin_set(crate::ipn::SetOptions {
                operator: Some(None),
                ..Default::default()
            })
            .await
            .expect("clear operator");
        }
        drop(root_resolved.hold);

        // Release the stalled lookup: it returned ReadWrite for the old operator, so it must notice
        // the change, re-resolve against the new state, and be denied without holding the gate.
        let _ = release_tx.send(());
        let non_owner_resolved = tokio::time::timeout(Duration::from_secs(5), non_owner)
            .await
            .expect("non-owner must finish after lookup unblocks")
            .expect("join");
        assert!(
            !non_owner_resolved.access.can_write(),
            "stale grant from before root's change must not survive re-verification"
        );
        assert!(
            non_owner_resolved.hold.is_none(),
            "denied non-owner must not return a profile hold"
        );
        assert!(
            !non_owner_resolved.matched_operator,
            "denied non-owner must not report an operator match"
        );
        assert!(
            calls.load(Ordering::SeqCst) >= 2,
            "lookup must re-run after operator/profile changed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `up --reset` must carry the operator match from the initial lookup through the
    /// `(profile, operator)` recheck instead of running a second `getpwnam_r` account lookup while
    /// holding the shared profile gate.
    #[tokio::test]
    async fn operator_reset_reuses_initial_operator_match_without_lookup_under_gate() {
        let (backend, dir) = down_backend("operator-reset-no-second-lookup").await;
        // Use a username that does not exist in the host's passwd database: if `dispatch` did a
        // second `auth::operator_uid_from_name` lookup under the gate, it would return `None` and
        // wipe `operator_user` during `up --reset`.
        let synthetic_op = "tailnetd-no-such-operator-user-9b";
        {
            let mut be = backend.lock().await;
            be.begin_set(crate::ipn::SetOptions {
                operator: Some(Some(synthetic_op.into())),
                hostname: Some("before-reset".into()),
                ..Default::default()
            })
            .await
            .expect("seed operator and hostname");
        }
        let policy = ConnAuth::Policy(AuthPolicy::with_owner_euid(0));
        let req = Request::Up {
            authkey: None,
            hostname: None,
            control_url: Some("http://127.0.0.1:1".into()),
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
            reset: true,
            force_reauth: false,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        };
        let resolved = resolve_under_profile_hold_with(
            policy,
            Some(1000),
            &backend,
            &req,
            |_policy, _uid, op| async move {
                if op.as_deref() == Some(synthetic_op) {
                    (Access::ReadWrite, true)
                } else {
                    (Access::ReadOnly, false)
                }
            },
        )
        .await;
        assert!(resolved.access.can_write());
        assert!(resolved.matched_operator);
        assert!(resolved.hold.is_some());

        let _ = dispatch_with_operator_match(
            req,
            resolved.access,
            Some(1000),
            resolved.matched_operator,
            &backend,
        )
        .await;
        drop(resolved.hold);

        let be = backend.lock().await;
        assert_eq!(
            be.operator_user(),
            Some(synthetic_op),
            "up --reset must preserve operator from initial lookup without a second OS lookup"
        );
        drop(be);
        let persisted = crate::prefs::Prefs::load(&dir.join("prefs.json"))
            .await
            .expect("load persisted prefs after reset");
        assert_eq!(
            persisted.operator_user.as_deref(),
            Some(synthetic_op),
            "persisted prefs must keep operator after up --reset"
        );
        assert_eq!(
            persisted.hostname, None,
            "up --reset must clear the seeded pre-reset hostname in persisted prefs"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The daemon owner (or root) who is also the active profile's `--operator` keeps that grant
    /// on `up --reset` without `--operator`, as Go's `applyImplicitPrefs` does for any invoking
    /// user named by the grant (`cmd/tailscale/cli/up.go:1162-1163`).
    #[tokio::test]
    async fn owner_who_is_the_operator_keeps_it_on_reset() {
        let Some(uid) = auth::operator_uid_from_name("nobody") else {
            eprintln!("skipping: no `nobody` user on this host");
            return;
        };
        let (backend, dir) = down_backend("owner-operator-reset").await;
        backend
            .lock()
            .await
            .begin_set(crate::ipn::SetOptions {
                operator: Some(Some("nobody".into())),
                hostname: Some("before-reset".into()),
                ..Default::default()
            })
            .await
            .expect("seed operator and hostname");
        let req = Request::Up {
            authkey: None,
            hostname: None,
            control_url: Some("http://127.0.0.1:1".into()),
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
            reset: true,
            force_reauth: false,
            ephemeral: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: None,
            expected_profile: None,
        };
        let policy = ConnAuth::Policy(AuthPolicy::with_owner_euid(uid));
        let resolved = resolve_under_profile_hold(policy, Some(uid), &backend, &req).await;
        assert!(
            resolved.hold.is_none(),
            "an owner write takes no profile gate"
        );
        let _ = dispatch_with_operator_match(
            req,
            resolved.access,
            Some(uid),
            resolved.matched_operator,
            &backend,
        )
        .await;
        assert_eq!(
            backend.lock().await.operator_user(),
            Some("nobody"),
            "an owner who is the operator keeps the grant on up --reset"
        );
        let persisted = crate::prefs::Prefs::load(&dir.join("prefs.json"))
            .await
            .expect("load persisted prefs after owner reset");
        assert_eq!(
            persisted.operator_user.as_deref(),
            Some("nobody"),
            "persisted prefs must keep operator after owner up --reset"
        );
        assert_eq!(
            persisted.hostname, None,
            "owner up --reset must clear the seeded pre-reset hostname in persisted prefs"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stalled blocking account lookup must not hold Tokio runtime drop after connection
    /// handlers are aborted on daemon teardown.
    #[test]
    fn stalled_account_lookup_does_not_block_runtime_shutdown() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build runtime");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let handle = rt.spawn(async move {
            run_detached_account_lookup(Access::ReadOnly, move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
                Access::ReadWrite
            })
            .await
        });

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("blocking lookup must start");
        handle.abort();

        let (dropped_tx, dropped_rx) = std::sync::mpsc::channel::<()>();
        let dropper = std::thread::spawn(move || {
            drop(rt);
            let _ = dropped_tx.send(());
        });
        let dropped = dropped_rx.recv_timeout(std::time::Duration::from_millis(500));
        // Always release the parked lookup thread so the test never leaks it, even on failure.
        let _ = release_tx.send(());
        let _ = dropper.join();
        assert!(
            dropped.is_ok(),
            "Tokio runtime drop must not wait on a stalled account lookup"
        );
    }

    /// `nc` and a waiting `file_list` read the grant and take the device under one profile hold:
    /// a profile switch cannot land after the grant is read and before the device is taken, and
    /// the hold ends once the device is taken, so a running stream does not block a switch.
    #[tokio::test]
    async fn a_stream_grant_holds_off_a_profile_switch_until_it_has_taken_the_device() {
        use std::time::Duration;

        let (backend, dir) = down_backend("stream-grant-hold").await;
        let operator = ConnAuth::Fixed(Access::ReadWrite);
        let stream_limit = Arc::new(ConnPool::new(1, 0));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let granting = {
            let backend = Arc::clone(&backend);
            let stream_limit = Arc::clone(&stream_limit);
            tokio::spawn(async move {
                let req = Request::Nc {
                    host: "peer".into(),
                    port: 22,
                };
                grant_stream(
                    operator,
                    Some(1000),
                    &backend,
                    &req,
                    &stream_limit,
                    async |_| {
                        let _ = entered_tx.send(());
                        let _ = release_rx.await;
                    },
                )
                .await
                .is_ok()
            })
        };
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("the grant reaches the device step")
            .expect("entered");

        // The grant is read, the device not yet taken: a switch must wait.
        let spawn_switch = || {
            let backend = Arc::clone(&backend);
            tokio::spawn(async move {
                let req = Request::SwitchProfile {
                    target: "work".into(),
                };
                let hold = resolve_under_profile_hold(operator, Some(1000), &backend, &req)
                    .await
                    .hold;
                drop(hold);
            })
        };
        let switching = spawn_switch();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !switching.is_finished(),
            "a profile switch must wait until the stream has taken its device"
        );
        release_tx.send(()).expect("release the device step");
        assert!(
            tokio::time::timeout(Duration::from_secs(5), granting)
                .await
                .expect("the grant finishes")
                .expect("join"),
            "an operator is granted the stream"
        );
        tokio::time::timeout(Duration::from_secs(5), switching)
            .await
            .expect("the switch proceeds once the device is taken")
            .expect("join");

        // The stream itself (its permit still held) does not block a later switch.
        let req = Request::FileList { wait_sec: Some(5) };
        let held = grant_stream(
            operator,
            Some(1000),
            &backend,
            &req,
            &stream_limit,
            async |_| (),
        )
        .await;
        assert!(held.is_ok(), "an operator is granted the wait");
        tokio::time::timeout(Duration::from_secs(5), spawn_switch())
            .await
            .expect("a running stream must not block a profile switch")
            .expect("join");
        drop(held);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `nc` and waiting `file_list` arms read their grant under the profile hold: while a
    /// profile switch holds it, neither answers; once the switch is done, both are authorized
    /// against the profile now active (and here find no node up).
    #[tokio::test]
    async fn nc_and_file_list_wait_are_authorized_after_an_in_flight_profile_switch() {
        use std::time::Duration;

        let (backend, dir) = down_backend("stream-arms-hold").await;
        for req in [
            r#"{"cmd":"nc","host":"peer","port":22}"#,
            r#"{"cmd":"file_list","wait_sec":1}"#,
        ] {
            let gate = backend.lock().await.profile_gate();
            let switch_hold = gate.write_owned().await;
            let (client, server) = UnixStream::pair().unwrap();
            let task = tokio::spawn(handle_conn(
                server,
                Access::ReadWrite,
                Some(1000),
                Arc::clone(&backend),
                Arc::new(ConnPool::new(4, 0)),
                Arc::new(Notify::new()),
            ));
            let mut peer = BufReader::new(client);
            peer.get_mut()
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            let mut line = String::new();
            assert!(
                tokio::time::timeout(Duration::from_millis(200), peer.read_line(&mut line))
                    .await
                    .is_err(),
                "{req} must not be answered while a profile switch is in flight, got {line:?}"
            );
            drop(switch_hold);
            tokio::time::timeout(Duration::from_secs(5), peer.read_line(&mut line))
                .await
                .expect("answered once the switch is done")
                .unwrap();
            assert_eq!(
                line, "{\"kind\":\"error\",\"message\":\"node is not up\"}\n",
                "{req}"
            );
            drop(peer);
            task.await.unwrap().unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn finished_connection_handlers_are_reaped() {
        let mut conns: JoinSet<()> = JoinSet::new();
        for _ in 0..3 {
            conns.spawn(async {});
        }
        let (_hold, release) = tokio::sync::oneshot::channel::<()>();
        conns.spawn(async move {
            let _ = release.await;
        });
        // Let the three short handlers run to completion.
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        reap_finished_handlers(&mut conns);
        assert_eq!(conns.len(), 1, "only the live handler may stay tracked");
        conns.abort_all();
    }

    #[tokio::test]
    async fn operator_pref_change_takes_effect_mid_connection() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        // Mirrors Go `ipn/ipnserver/server.go:218`: `OperatorUserID()` is re-read per request,
        // so setting or clearing `--operator` takes effect on an already-open connection.
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-op-reread-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.expect("load backend")));

        // The operator pref is a USERNAME (Go `OperatorUserID` looks it up with
        // `LookupByUsername`), so the test needs a real non-root, non-admin account: `nobody`
        // exists on Linux and macOS.
        let Some(synthetic_uid) = auth::operator_uid_from_name("nobody") else {
            eprintln!("skipping: no `nobody` user on this host");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        assert_ne!(synthetic_uid, 0);
        let policy = AuthPolicy::with_owner_euid(0);
        let (client, server) = UnixStream::pair().expect("socket pair");
        let stream_limit = Arc::new(new_stream_pool());
        let stop_requested = Arc::new(Notify::new());
        let task = tokio::spawn(handle_conn_with_auth(
            server,
            ConnAuth::Policy(policy),
            Some(synthetic_uid),
            Arc::clone(&backend),
            stream_limit,
            stop_requested,
        ));

        let (read_half, mut write_half) = client.into_split();
        let mut reader = BufReader::new(read_half);
        async fn send_down(w: &mut tokio::net::unix::OwnedWriteHalf) {
            let line = serde_json::to_string(&Request::Down { reason: None }).unwrap();
            w.write_all(line.as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
            w.flush().await.unwrap();
        }

        // 1. Before `--operator` is set: denied.
        send_down(&mut write_half).await;
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        assert_eq!(
            resp.trim(),
            r#"{"kind":"error","message":"prefs write access denied"}"#,
            "non-operator must be denied before --operator is set"
        );

        // 2. Root sets `--operator=nobody`: the very next request on the SAME connection succeeds.
        let set_op = Request::Set {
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
            operator: Some(Some("nobody".to_string())),
            nickname: None,
            report_posture: None,
            webclient: None,
            exit_node_allow_lan_access: None,
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            expected_profile: None,
        };
        let _ = dispatch(set_op, Access::ReadWrite, Some(0), &backend).await;

        send_down(&mut write_half).await;
        resp.clear();
        reader.read_line(&mut resp).await.unwrap();
        assert!(
            !resp.contains("prefs write access denied"),
            "configured operator must be allowed on the next request: got {resp}"
        );

        // 3. Root clears `--operator`: the next request on the SAME connection is denied again.
        let clear_op = Request::Set {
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
            operator: Some(None),
            nickname: None,
            report_posture: None,
            webclient: None,
            exit_node_allow_lan_access: None,
            linux_netfilter: crate::prefs::LinuxNetfilterEdit::default(),
            expected_profile: None,
        };
        let _ = dispatch(clear_op, Access::ReadWrite, Some(0), &backend).await;

        send_down(&mut write_half).await;
        resp.clear();
        reader.read_line(&mut resp).await.unwrap();
        assert_eq!(
            resp.trim(),
            r#"{"kind":"error","message":"prefs write access denied"}"#,
            "clearing --operator must deny the next request on the same connection"
        );

        drop(write_half);
        drop(reader);
        task.await.expect("join").expect("handle_conn ok");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each refusal is Go's 403 body and NOTHING ELSE. `http.Error(w, "shutdown access denied",
    /// …)` writes exactly those bytes, so a consumer that compares a whole body against upstream's
    /// has to keep matching here. Pinned with `assert_eq!` rather than `starts_with`, because a
    /// prefix assertion is precisely what let a remediation clause grow onto the end of Go's
    /// sentence without any test noticing.
    #[test]
    fn the_two_refusals_are_gos_bodies_verbatim() {
        assert_eq!(
            ShutdownRefusal::AccessDenied.message(),
            "shutdown access denied"
        );
        assert_eq!(
            ShutdownRefusal::DeniedByPolicy.message(),
            "shutdown access denied by policy"
        );
    }

    /// The remediation an operator needs did not disappear when it came off the wire — it is on the
    /// refusal, for the log line to carry. Held here so a future edit cannot quietly empty it and
    /// leave the log saying only "denied".
    #[test]
    fn each_refusal_carries_an_off_the_wire_remediation() {
        let access = ShutdownRefusal::AccessDenied.hint();
        let policy = ShutdownRefusal::DeniedByPolicy.hint();
        assert!(
            access.contains("root"),
            "the access hint must say who may stop the daemon, got: {access}"
        );
        assert!(
            policy.contains("AllowTailscaledRestart"),
            "the policy hint must name the key that lifts the refusal, got: {policy}"
        );
        for hint in [access, policy] {
            assert!(
                !hint.starts_with("shutdown access denied"),
                "the hint is logged BESIDE the message, not appended to it, got: {hint}"
            );
        }
    }

    /// `shutdown` is a write for the authorization gate. Pinned through the gate itself (not
    /// re-derived), because the first rung of the ladder is exactly `auth::authorize` and a
    /// misclassification there would silently hand the power to stop the daemon to any local user
    /// who can reach the socket.
    #[test]
    fn shutdown_is_classified_as_a_write_by_the_auth_gate() {
        assert_eq!(
            auth::authorize(&Request::Shutdown, Access::ReadOnly),
            Err(crate::auth::Denied),
            "`shutdown` must be a write verb"
        );
        assert_eq!(
            auth::authorize(&Request::Shutdown, Access::ReadWrite),
            Ok(())
        );
    }

    /// Default deny, over the real process-global policy registry: a daemon started without a
    /// `--syspolicy-file` (which is every daemon in this test binary — no unit test registers a
    /// source) reads `AllowTailscaledRestart` as false, so `shutdown` is refused. This is the
    /// pre-existing behaviour of the fork and it stays the default; the verb only ever does
    /// something when an administrator asked for it.
    #[test]
    fn the_policy_denies_shutdown_by_default() {
        assert!(
            !shutdown_allowed_by_policy(),
            "with no policy source registered, `AllowTailscaledRestart` must read false"
        );
        assert_eq!(
            shutdown_verdict(Access::ReadWrite, shutdown_allowed_by_policy),
            Err(ShutdownRefusal::DeniedByPolicy),
            "an unconfigured daemon must refuse `shutdown` even from its owner"
        );
    }

    /// Exact lag message from Go `ipn/ipnlocal/local.go:3960` and engine `WatchError::Lagged`.
    const LAG_MESSAGE: &str = "IPN bus consumer fell behind; closing watch";

    /// Scripted [`BusWatcher`] for deterministic offline tests of `stream_notify`'s lag handling.
    /// Records when it is dropped, and with a [`DropProbe`] what the client could read by then, so
    /// tests can assert drop-before-write ordering.
    struct ScriptedBusWatcher {
        rx: tokio::sync::mpsc::UnboundedReceiver<BusRecvResult>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
        probe: Option<DropProbe>,
    }

    impl ScriptedBusWatcher {
        fn pair() -> (
            tokio::sync::mpsc::UnboundedSender<BusRecvResult>,
            Self,
            Arc<std::sync::atomic::AtomicBool>,
        ) {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let watcher = Self {
                rx,
                dropped: Arc::clone(&dropped),
                probe: None,
            };
            (tx, watcher, dropped)
        }

        fn with_probe(mut self, probe: DropProbe) -> Self {
            self.probe = Some(probe);
            self
        }
    }

    impl Drop for ScriptedBusWatcher {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Records, when dropped, how many bytes the client end of a watch socket could read at that
    /// moment. Production must drop the watcher (and the device) BEFORE it writes the terminal lag
    /// frame, so a test that has read every earlier frame expects 0. Had the frame gone out first,
    /// the peek would see its bytes: the check fails deterministically, not by timing.
    struct DropProbe {
        peer: std::os::unix::net::UnixStream,
        unread_at_drop: Arc<std::sync::Mutex<Option<usize>>>,
    }

    impl DropProbe {
        fn new(
            peer: &std::os::unix::net::UnixStream,
        ) -> (Self, Arc<std::sync::Mutex<Option<usize>>>) {
            let unread_at_drop = Arc::new(std::sync::Mutex::new(None));
            let probe = Self {
                peer: peer.try_clone().expect("clone the client socket"),
                unread_at_drop: Arc::clone(&unread_at_drop),
            };
            (probe, unread_at_drop)
        }
    }

    impl Drop for DropProbe {
        fn drop(&mut self) {
            let mut buf = [0u8; 4096];
            // `UnixStream::peek` is unstable, so peek through `recv(2)`, without blocking.
            // SAFETY: the fd is open (owned by `self.peer`) and `buf` is a live, writable buffer of
            // `buf.len()` bytes.
            let n = unsafe {
                use std::os::fd::AsRawFd;
                libc::recv(
                    self.peer.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            let unread = if n >= 0 {
                n as usize
            } else {
                let e = std::io::Error::last_os_error();
                assert_eq!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock,
                    "peeking the client socket: {e}"
                );
                0
            };
            *self.unread_at_drop.lock().unwrap() = Some(unread);
        }
    }

    /// A watch socket pair: the server's write half, the client's reader, and a std handle on the
    /// client end for a [`DropProbe`].
    fn probed_socket_pair() -> (
        tokio::net::unix::OwnedWriteHalf,
        BufReader<tokio::net::unix::OwnedReadHalf>,
        std::os::unix::net::UnixStream,
    ) {
        let (client, server) = std::os::unix::net::UnixStream::pair().expect("pair");
        client.set_nonblocking(true).unwrap();
        server.set_nonblocking(true).unwrap();
        let peer = client.try_clone().expect("clone the client socket");
        let (_server_read, write_half) = UnixStream::from_std(server).unwrap().into_split();
        let (client_read, _client_write) = UnixStream::from_std(client).unwrap().into_split();
        (write_half, BufReader::new(client_read), peer)
    }

    /// The daemon-side feeds of one test epoch, none ticking. Keep the senders alive for the test.
    struct QuietFeeds {
        _life_tx: tokio::sync::watch::Sender<u64>,
        life: tokio::sync::watch::Receiver<u64>,
        _prefs_tx: tokio::sync::watch::Sender<PrefsTick>,
        prefs_rx: tokio::sync::watch::Receiver<PrefsTick>,
        _policy_tx: tokio::sync::watch::Sender<()>,
        policy_rx: tokio::sync::watch::Receiver<()>,
        _sugg_tx: tokio::sync::watch::Sender<String>,
        suggested_rx: tokio::sync::watch::Receiver<String>,
        outgoing: crate::ipn::outgoing::OutgoingFiles,
        outgoing_rx: tokio::sync::watch::Receiver<Vec<crate::localapi::OutgoingFileView>>,
        last_health: Option<tailscale::HealthState>,
        versions_tx: tokio::sync::watch::Sender<Option<tailscale::ClientVersion>>,
        seen_version: Option<Option<tailscale::ClientVersion>>,
        checks_seen: u64,
    }

    impl QuietFeeds {
        fn new() -> Self {
            let (_life_tx, life) = tokio::sync::watch::channel(0u64);
            let (_prefs_tx, prefs_rx) = tokio::sync::watch::channel(PrefsTick::default());
            let (_policy_tx, policy_rx) = tokio::sync::watch::channel(());
            let (_sugg_tx, suggested_rx) = tokio::sync::watch::channel(String::new());
            let outgoing = crate::ipn::outgoing::OutgoingFiles::default();
            Self {
                outgoing_rx: outgoing.subscribe(),
                outgoing,
                _life_tx,
                life,
                _prefs_tx,
                prefs_rx,
                _policy_tx,
                policy_rx,
                _sugg_tx,
                suggested_rx,
                last_health: None,
                versions_tx: tokio::sync::watch::channel(None).0,
                seen_version: None,
                checks_seen: 0,
            }
        }

        fn feeds(&mut self) -> EpochFeeds<'_> {
            EpochFeeds {
                life: &mut self.life,
                prefs_rx: &mut self.prefs_rx,
                policy_rx: &mut self.policy_rx,
                suggested_rx: &mut self.suggested_rx,
                outgoing_rx: &mut self.outgoing_rx,
                prefs: false,
                policy: false,
                suspend_when_behind: false,
                health_actions: false,
                last_health: &mut self.last_health,
                versions: Some(self.versions_tx.subscribe()),
                seen_version: &mut self.seen_version,
                checks_seen: &mut self.checks_seen,
                engine_tick: None,
                resume: None,
            }
        }
    }

    /// Run the production epoch loop on `watcher` in its own task, as `stream_notify` does.
    fn spawn_epoch(
        watcher: ScriptedBusWatcher,
        mut write_half: tokio::net::unix::OwnedWriteHalf,
        backend: Arc<Mutex<Backend>>,
    ) -> tokio::task::JoinHandle<bool> {
        tokio::spawn(async move {
            let mut feeds = QuietFeeds::new();
            let mut session = NotifySession::new(true).expect("session");
            let end = stream_epoch(
                watcher,
                &std::sync::Weak::new(),
                false,
                &mut write_half,
                &mut session,
                &backend,
                feeds.feeds(),
            )
            .await;
            matches!(end, EpochEnd::Done)
        })
    }

    impl BusWatcher for ScriptedBusWatcher {
        async fn recv_bus(&mut self) -> BusRecvResult {
            self.rx.recv().await.unwrap_or(Ok(None))
        }
    }

    /// Read one raw JSON line from `reader`, returning `Ok(None)` on actual EOF (`read_line == 0`).
    async fn read_notify_line_or_eof(
        reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    ) -> Option<String> {
        let mut line = String::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_line(&mut line),
        )
        .await
        .expect("a frame or EOF within 5s")
        .expect("read line");
        if n == 0 { None } else { Some(line) }
    }

    /// Go `ipn/ipnlocal/local.go:3960,4409-4460`: when a slow masked watch lags on the live
    /// stream, the daemon must drop its watcher before writing, emit exactly one terminal
    /// `Notify` frame carrying the lag error (with no data fields), and close the stream (EOF)
    /// while a healthy sibling watcher keeps receiving frames. Both run the production epoch loop.
    #[tokio::test]
    async fn lag_on_live_stream_drops_watcher_writes_terminal_frame_and_closes_while_sibling_lives()
    {
        let (dir, backend) = fg_backend("lag-live").await;
        let (slow_write, mut slow_reader, slow_peer) = probed_socket_pair();
        let (slow_probe, slow_unread_at_drop) = DropProbe::new(&slow_peer);
        let (slow_tx, slow_watcher, slow_dropped) = ScriptedBusWatcher::pair();
        let slow_task = spawn_epoch(
            slow_watcher.with_probe(slow_probe),
            slow_write,
            backend.clone(),
        );

        let (fast_write, mut fast_reader, _fast_peer) = probed_socket_pair();
        let (fast_tx, fast_watcher, fast_dropped) = ScriptedBusWatcher::pair();
        let fast_task = spawn_epoch(fast_watcher, fast_write, backend.clone());

        // Deliver a healthy first frame to both watchers (consumes both session IDs).
        let mut running = tailscale::Notify::default();
        running.state = Some(tailscale::DeviceState::Running);
        slow_tx.send(Ok(Some(running.clone()))).unwrap();
        fast_tx.send(Ok(Some(running.clone()))).unwrap();

        let slow_first = next_notify_frame(&mut slow_reader).await;
        assert_eq!(slow_first.state.as_deref(), Some("Running"));
        assert!(slow_first.session_id.is_some());
        let fast_first = next_notify_frame(&mut fast_reader).await;
        assert_eq!(fast_first.state.as_deref(), Some("Running"));
        assert!(fast_first.session_id.is_some());

        // Now the slow watcher lags while the fast watcher keeps receiving updates.
        slow_tx.send(Err(LAG_MESSAGE.to_string())).unwrap();
        let line = read_notify_line_or_eof(&mut slow_reader)
            .await
            .expect("terminal lag frame");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(
            parsed,
            serde_json::json!({
                "kind": "notify",
                "version": NOTIFY_VERSION,
                "error": LAG_MESSAGE,
            }),
            "terminal lag frame must carry only kind, version, and error"
        );
        // After the terminal frame, the server closes the connection (actual EOF).
        assert_eq!(
            read_notify_line_or_eof(&mut slow_reader).await,
            None,
            "watch must close with EOF right after the terminal lag frame"
        );
        assert!(
            slow_task.await.expect("slow task join"),
            "a lag ends the watch"
        );
        assert!(
            slow_dropped.load(std::sync::atomic::Ordering::SeqCst),
            "lagged watcher must be dropped"
        );
        assert_eq!(
            *slow_unread_at_drop.lock().unwrap(),
            Some(0),
            "the watcher must be dropped before the terminal frame is written"
        );

        // Healthy sibling is completely unaffected and still receives frames.
        assert!(!fast_dropped.load(std::sync::atomic::Ordering::SeqCst));
        let mut starting = tailscale::Notify::default();
        starting.state = Some(tailscale::DeviceState::Connecting);
        fast_tx.send(Ok(Some(starting))).unwrap();
        let fast_second = next_notify_frame(&mut fast_reader).await;
        assert_eq!(fast_second.state.as_deref(), Some("Starting"));

        // A closed bus is a reattach, not the end of the watch.
        drop(fast_tx);
        assert!(!fast_task.await.expect("fast task join"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Write `count` single bytes to `server`. `false` when its buffer is full before that.
    fn fill_socket(server: &std::os::unix::net::UnixStream, count: usize) -> bool {
        use std::io::Write as _;
        let mut server = server;
        (0..count).all(|_| matches!(server.write(b"\n"), Ok(1)))
    }

    /// How many single bytes [`fill_socket`] can put into a new socket pair so that it still takes
    /// one write of `frame`, and nothing after it until the client reads. How much a socket buffers
    /// differs by system, so this is measured.
    fn fill_that_leaves_room_for_one(frame: &[u8]) -> usize {
        use std::io::Write as _;
        let fits = |fill: usize| {
            let (_client, server) = std::os::unix::net::UnixStream::pair().expect("pair");
            server.set_nonblocking(true).unwrap();
            fill_socket(&server, fill)
                && matches!((&server).write(frame), Ok(n) if n == frame.len())
        };
        assert!(fits(0), "an empty socket must take the frame");
        let mut over = 1;
        while fits(over) {
            over *= 2;
        }
        let mut most = over / 2;
        while over - most > 1 {
            let mid = most + (over - most) / 2;
            if fits(mid) {
                most = mid;
            } else {
                over = mid;
            }
        }
        most
    }

    /// How many bytes `client` could read now.
    fn unread_bytes(client: &std::os::unix::net::UnixStream) -> usize {
        use std::os::fd::AsRawFd as _;
        let mut n: libc::c_int = 0;
        // SAFETY: the fd is open (borrowed from `client`) and FIONREAD writes one `c_int`.
        let rc = unsafe { libc::ioctl(client.as_raw_fd(), libc::FIONREAD, &mut n) };
        assert_eq!(rc, 0, "FIONREAD: {}", std::io::Error::last_os_error());
        usize::try_from(n).unwrap()
    }

    /// `engine_updates` sends the engine's counters every 2 seconds: zeros while the node is down,
    /// and what the engine answers once there is a device. The request goes over a real LocalAPI
    /// connection, so the bit is followed from the wire to the frame.
    #[tokio::test]
    async fn engine_updates_arrive_every_two_seconds_with_and_without_a_device() {
        let (dir, backend) = fg_backend("engine-updates").await;
        let mut conn = fg_connect(&backend);
        let started = std::time::Instant::now();
        conn.writer
            .write_all(b"{\"cmd\":\"watch\",\"engine_updates\":true}\n")
            .await
            .unwrap();
        for tick in 1..=2 {
            let frame = next_notify_frame(&mut conn.reader).await;
            assert_eq!(frame.engine, Some(Box::default()));
            assert!(
                started.elapsed() >= ENGINE_UPDATES_EVERY * tick,
                "tick {tick} came after {:?}",
                started.elapsed()
            );
        }
        // The engine answers before the node has registered, too.
        let _control = {
            let mut be = backend.lock().await;
            be.install_registering_device_for_test().await
        };
        loop {
            let frame = next_notify_frame(&mut conn.reader).await;
            if let Some(engine) = frame.engine {
                assert_eq!((engine.num_live, engine.r_bytes), (0, 0));
                break;
            }
        }
        conn.task.abort();
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Received bytes stay received bytes, in the totals and for each peer.
    #[test]
    fn engine_counters_keep_their_direction() {
        let key: tailscale::keys::NodePublicKey =
            format!("nodekey:{}", "11".repeat(32)).parse().unwrap();
        let mut peer = tailscale::PeerTraffic::default();
        (peer.rx_bytes, peer.tx_bytes) = (1, 2);
        let mut status = tailscale::EngineStatus::default();
        (status.rx_bytes, status.tx_bytes, status.live_derps) = (3, 4, 5);
        status.live_peers.insert(key, peer);
        let view = engine_status_view(status);
        assert_eq!((view.r_bytes, view.w_bytes), (3, 4));
        assert_eq!((view.num_live, view.live_derps), (1, 5));
        let peer = &view.live_peers[&key.to_string()];
        assert_eq!((peer.rx_bytes, peer.tx_bytes), (1, 2));
    }

    /// A watch that did not ask for engine updates gets none.
    #[tokio::test]
    async fn a_watch_without_the_engine_bit_gets_no_engine_frame() {
        let (dir, backend) = fg_backend("no-engine-updates").await;
        let mut conn = fg_connect(&backend);
        conn.writer
            .write_all(b"{\"cmd\":\"watch\",\"prefs\":true}\n")
            .await
            .unwrap();
        assert!(next_notify_frame(&mut conn.reader).await.prefs.is_some());
        let mut line = String::new();
        let more = tokio::time::timeout(
            ENGINE_UPDATES_EVERY + std::time::Duration::from_millis(500),
            conn.reader.read_line(&mut line),
        )
        .await;
        assert!(more.is_err(), "unexpected frame: {line}");
        conn.task.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    fn client_version(version: &str) -> tailscale::ClientVersion {
        serde_json::from_value(serde_json::json!({ "LatestVersion": version })).unwrap()
    }

    /// A version control sends reaches a masked watch only while the update-check pref is on, and in
    /// Go's JSON shape.
    #[tokio::test]
    async fn a_client_version_reaches_a_watch_only_while_update_checks_are_on() {
        for check in [true, false] {
            let (dir, backend) = fg_backend(&format!("client-version-{check}")).await;
            backend.lock().await.set_update_check_for_test(check);
            let (mut write_half, mut reader, _peer) = probed_socket_pair();
            let (_bus, watcher, _dropped) = ScriptedBusWatcher::pair();
            let mut feeds = QuietFeeds::new();
            let (versions, outgoing) = (feeds.versions_tx.clone(), feeds.outgoing.clone());
            let watch = tokio::spawn(async move {
                let mut session = NotifySession::new(false).unwrap();
                stream_epoch(
                    watcher,
                    &std::sync::Weak::new(),
                    false,
                    &mut write_half,
                    &mut session,
                    &backend,
                    feeds.feeds(),
                )
                .await;
            });
            // The epoch subscribes when it starts; a version sent before would be the front-load.
            while versions.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
            versions.send_replace(Some(client_version("1.110.0")));
            if check {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert!(
                    line.contains(r#""client_version":{"LatestVersion":"1.110.0"}"#),
                    "{line}"
                );
            } else {
                let early = std::time::Duration::from_millis(100);
                let frame = tokio::time::timeout(early, next_notify_frame(&mut reader)).await;
                assert!(frame.is_err(), "{frame:?}");
            }
            let _sending = outgoing.start("nPeer", "a.txt", 3).unwrap();
            let frame = next_notify_frame(&mut reader).await;
            assert_eq!(frame.client_version, None);
            assert!(frame.outgoing_files.is_some());
            watch.abort();
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    async fn send_line(backend: &Arc<Mutex<Backend>>, line: &str) -> FgConn {
        let mut conn = fg_connect(backend);
        conn.writer
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
        conn
    }

    /// Go builds one initial notify (`ipn/ipnlocal/local.go:4099-4152`), so a client that reads a
    /// single frame has all that it asked for. A resumed session starts over with the same.
    /// Turning update checks on sends the known version to every watch (`:5956-5962`).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_first_frame_has_all_that_a_watch_asked_for() {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        let (dir, backend) = fg_backend("first-frame").await;
        let version = client_version("1.110.0");
        let answer = tokio::sync::watch::Sender::new(Answer::Accept);
        let map = serde_json::json!({
            "ClientVersion": version,
            "Peers": [{
                "ID": 2, "StableID": "nPEER", "Name": "peer.tail.ts.net.",
                "Key": format!("nodekey:{}", "11".repeat(32)),
                "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"],
                "MachineAuthorized": true, "HomeDERP": 900,
                "DiscoKey": format!("discokey:{}", "22".repeat(32)),
            }],
            "DERPMap": {"Regions": {"900": {
                "RegionID": 900, "RegionCode": "tst", "RegionName": "Test",
                "Nodes": [{
                    "Name": "900a", "RegionID": 900, "HostName": "derp.invalid",
                    "IPv4": "127.0.0.1", "IPv6": "none", "STUNPort": -1, "DERPPort": 1,
                }],
            }}},
        });
        let url = control_with_map(answer.subscribe(), map).await;
        let dev = {
            let mut be = backend.lock().await;
            be.set_update_check_for_test(true);
            be.install_device_for_test(url).await
        };
        let mut versions = dev.watch_client_version();
        let known = tokio::time::timeout(
            std::time::Duration::from_secs(40),
            versions.wait_for(Option::is_some),
        );
        known.await.expect("a version in time").unwrap();
        drop(versions);
        let version = Some(Box::new(version));

        // Traffic to the peer, which never answers, starts a handshake.
        let line = r#"{"cmd":"watch","peer_wireguard_state":true}"#;
        let mut states = send_line(&backend, line).await;
        assert_eq!(next_notify_frame(&mut states.reader).await.peer_state, None);
        let dial = tokio::spawn(async move {
            dev.tcp_connect("100.64.0.2:80".parse().unwrap()).await.ok();
        });
        let in_handshake = |frame: &crate::localapi::NotifyView| {
            let states = frame.peer_state.as_ref();
            states.is_some_and(|states| states["nPEER"].peer_wireguard_state == "handshake")
        };
        // Health frames of the device may come in between.
        while !in_handshake(&next_notify_frame(&mut states.reader).await) {}

        // `tnet debug watch-ipn --initial-client-version --count=1`.
        let line = r#"{"cmd":"watch","policy":true,"peer_changes":true,"peer_patches":true,"initial_client_version":true}"#;
        let first = next_notify_frame(&mut send_line(&backend, line).await.reader).await;
        assert!(first.policy.is_some());
        assert_eq!(first.client_version, version);
        assert_eq!((first.state, first.net_map), (None, None));

        let line = r#"{"cmd":"watch","peer_wireguard_state":true}"#;
        let first = next_notify_frame(&mut send_line(&backend, line).await.reader).await;
        assert!(in_handshake(&first), "{first:?}");
        assert_eq!((first.state, first.net_map), (None, None));

        let line = r#"{"cmd":"watch","initial_state":true,"prefs":true,"policy":true,"initial_status":true,"initial_health":true,"initial_outgoing_files":true,"initial_client_version":true,"peer_wireguard_state":true}"#;
        let mut all = send_line(&backend, line).await;
        let mut id = None;
        for round in ["start", "resume"] {
            let first = loop {
                let frame = next_notify_frame(&mut all.reader).await;
                if frame.session_id.is_some() {
                    break frame;
                }
                assert_eq!(round, "resume", "{frame:?}");
            };
            assert!(first.state.is_some(), "{round}");
            assert!(first.prefs.is_some(), "{round}");
            assert!(first.policy.is_some(), "{round}");
            assert!(first.initial_status.is_some(), "{round}");
            assert!(first.health.is_some(), "{round}");
            assert!(first.outgoing_files.is_some(), "{round}");
            assert_eq!(first.client_version, version, "{round}");
            assert!(in_handshake(&first), "{round}");
            assert!(id.is_none() || id == first.session_id);
            id = first.session_id;
            let session = id.clone().unwrap();
            let resumed = fg_connect(&backend)
                .send(&Request::ResumeIpnBus { session })
                .await;
            assert!(matches!(resumed, Response::Ok { .. }), "{resumed:?}");
        }

        dial.abort();

        // A watch that asked for neither the prefs nor the version, with a node and without one.
        let line = r#"{"cmd":"watch","initial_outgoing_files":true}"#;
        let mut quiet = send_line(&backend, line).await;
        let first = next_notify_frame(&mut quiet.reader).await;
        assert!(first.outgoing_files.is_some(), "{first:?}");
        for node in [true, false] {
            if !node {
                let down = fg_connect(&backend)
                    .send(&Request::Down { reason: None })
                    .await;
                assert!(matches!(down, Response::Ok { .. }), "{down:?}");
            }
            for check in [false, true] {
                let set = format!(r#"{{"cmd":"set","update_check":{check}}}"#);
                let set = serde_json::from_str(&set).unwrap();
                let set = fg_connect(&backend).send(&set).await;
                assert!(matches!(set, Response::Ok { .. }), "{set:?}");
                // Let the watch see each change: it only looks at the last one.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            loop {
                let frame = next_notify_frame(&mut quiet.reader).await;
                assert_eq!(frame.prefs, None);
                if frame.client_version.is_some() {
                    assert_eq!(frame.client_version, version);
                    break;
                }
            }
            // Another pref is no reason to send it again.
            let nickname = Some(Some(format!("node-{node}")));
            let set = serde_json::json!({ "cmd": "set", "nickname": nickname });
            let set = serde_json::from_value(set).unwrap();
            let set = fg_connect(&backend).send(&set).await;
            assert!(matches!(set, Response::Ok { .. }), "{set:?}");
            let more = async {
                while next_notify_frame(&mut quiet.reader)
                    .await
                    .client_version
                    .is_none()
                {}
            };
            let more = tokio::time::timeout(std::time::Duration::from_millis(300), more).await;
            assert!(more.is_err(), "the version came again");
        }
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A node whose control server offers `version`, once the node has heard of it.
    async fn node_with_version(
        backend: &Arc<Mutex<Backend>>,
        version: &tailscale::ClientVersion,
    ) -> tokio::sync::watch::Sender<crate::ipn::late_start_tests::Answer> {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        let answer = tokio::sync::watch::Sender::new(Answer::Accept);
        let map = serde_json::json!({ "ClientVersion": version });
        let url = control_with_map(answer.subscribe(), map).await;
        let dev = backend.lock().await.install_device_for_test(url).await;
        let mut versions = dev.watch_client_version();
        let known = tokio::time::timeout(
            std::time::Duration::from_secs(40),
            versions.wait_for(Option::is_some),
        );
        known.await.expect("a version in time").unwrap();
        answer
    }

    async fn set_update_check(backend: &mut Backend, on: bool) {
        let set = crate::ipn::SetOptions {
            update_check: Some(on),
            ..Default::default()
        };
        backend.begin_set(set).await.unwrap();
    }

    /// Go keeps the version on the backend, not on the node (`ipn/ipnlocal/local.go:445,4738-4749`),
    /// and asks only for the mask bit and the pref (`:4134-4138`). So a watch hears it after a `down`
    /// too, and from a new node that control has told nothing yet.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_known_version_outlives_its_node() {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        let (dir, backend) = fg_backend("version-outlives").await;
        let version = client_version("1.110.0");
        let _answer = node_with_version(&backend, &version).await;
        let version = Some(Box::new(version));
        let line =
            r#"{"cmd":"watch","initial_state":true,"prefs":true,"initial_client_version":true}"#;
        let mut watch = send_line(&backend, line).await;
        let first = next_notify_frame(&mut watch.reader).await;
        assert_eq!(first.client_version, version);
        let id = first.session_id.expect("a session id");

        let down = fg_connect(&backend)
            .send(&Request::Down { reason: None })
            .await;
        assert!(matches!(down, Response::Ok { .. }), "{down:?}");
        assert!(backend.lock().await.device_handle().is_none());
        let resume = Request::ResumeIpnBus {
            session: id.clone(),
        };
        let resumed = fg_connect(&backend).send(&resume).await;
        assert!(matches!(resumed, Response::Ok { .. }), "{resumed:?}");
        let again = loop {
            let frame = next_notify_frame(&mut watch.reader).await;
            if frame.session_id.is_some() {
                break frame;
            }
        };
        assert_eq!(again.session_id, Some(id));
        assert!(again.prefs.is_some());
        assert_eq!(again.client_version, version, "resumed while down");

        let line = r#"{"cmd":"watch","initial_client_version":true}"#;
        let first = next_notify_frame(&mut send_line(&backend, line).await.reader).await;
        assert_eq!(first.client_version, version, "opened while down");
        set_update_check(&mut *backend.lock().await, false).await;
        let first = next_notify_frame(&mut send_line(&backend, line).await.reader).await;
        assert_eq!(first.client_version, None, "checks are off");
        set_update_check(&mut *backend.lock().await, true).await;

        // This node waits for a login, so control tells it nothing.
        let answer = tokio::sync::watch::Sender::new(Answer::LoginUrl(1));
        let url = control_with_map(answer.subscribe(), serde_json::json!({})).await;
        backend.lock().await.install_device_for_test(url).await;
        let first = next_notify_frame(&mut send_line(&backend, line).await.reader).await;
        assert_eq!(first.client_version, version, "on the next node");
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A node can hear of a version and stop before a watch looks at it. The version is known then, so
    /// the watch still tells of it while there is no node.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_watch_hears_of_a_version_whose_node_has_gone() {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        let (dir, backend) = fg_backend("version-of-gone-node").await;
        let line = r#"{"cmd":"watch","initial_outgoing_files":true}"#;
        let mut watch = send_line(&backend, line).await;
        let first = next_notify_frame(&mut watch.reader).await;
        assert_eq!(first.client_version, None);
        for version in ["1.110.0", "1.112.0"] {
            let version = client_version(version);
            let answer = tokio::sync::watch::Sender::new(Answer::Accept);
            let map = serde_json::json!({ "ClientVersion": version });
            let url = control_with_map(answer.subscribe(), map).await;
            // The watch cannot look at the node, because that takes the lock.
            let mut be = backend.lock().await;
            let dev = be.install_device_for_test(url).await;
            let mut versions = dev.watch_client_version();
            let heard = versions.wait_for(|heard| heard.as_ref() == Some(&version));
            let heard = tokio::time::timeout(std::time::Duration::from_secs(40), heard).await;
            heard.expect("a version in time").unwrap();
            be.down(crate::ipn::alwayson::Actor::Operator { reason: None })
                .await
                .unwrap();
            drop(be);
            let frame = async {
                loop {
                    let frame = next_notify_frame(&mut watch.reader).await;
                    if frame.client_version.is_some() {
                        return frame.client_version;
                    }
                }
            };
            let frame = tokio::time::timeout(std::time::Duration::from_secs(20), frame).await;
            assert_eq!(frame.expect("a version frame"), Some(Box::new(version)));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A watch that starts without a node hears the version that is known already once, in its first
    /// frame, and only if it asked. What control tells a later node is news to every watch.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_known_version_comes_once_without_a_node() {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        async fn down(backend: &Arc<Mutex<Backend>>) {
            let down = Request::Down { reason: None };
            let down = fg_connect(backend).send(&down).await;
            assert!(matches!(down, Response::Ok { .. }), "{down:?}");
        }
        /// Wake the watch, which then looks for a node.
        async fn wake(backend: &Arc<Mutex<Backend>>, name: &str) {
            let set = serde_json::json!({ "cmd": "set", "nickname": name });
            let set = serde_json::from_value(set).unwrap();
            let set = fg_connect(backend).send(&set).await;
            assert!(matches!(set, Response::Ok { .. }), "{set:?}");
        }
        async fn no_version(watch: &mut FgConn, when: &str) {
            let more = async {
                while next_notify_frame(&mut watch.reader)
                    .await
                    .client_version
                    .is_none()
                {}
            };
            let more = tokio::time::timeout(std::time::Duration::from_millis(400), more).await;
            assert!(more.is_err(), "the version came {when}");
        }
        let (dir, backend) = fg_backend("version-once").await;
        let version = client_version("1.110.0");
        let _answer = node_with_version(&backend, &version).await;
        down(&backend).await;
        for asked in [true, false] {
            let line = format!(
                r#"{{"cmd":"watch","initial_outgoing_files":true,"initial_client_version":{asked}}}"#
            );
            let mut watch = send_line(&backend, &line).await;
            let first = next_notify_frame(&mut watch.reader).await;
            let known = Some(Box::new(version.clone()));
            assert_eq!(first.client_version, known.clone().filter(|_| asked));
            down(&backend).await;
            no_version(&mut watch, "again without a node").await;

            // This node waits for a login, so control tells it nothing.
            let answer = tokio::sync::watch::Sender::new(Answer::LoginUrl(1));
            let url = control_with_map(answer.subscribe(), serde_json::json!({})).await;
            let dev = backend.lock().await.install_device_for_test(url).await;
            drop(dev);
            wake(&backend, &format!("silent-{asked}")).await;
            no_version(&mut watch, "from a node that has none").await;
            down(&backend).await;
            no_version(&mut watch, "after a node that had none").await;

            // The watch looks at this node only after control has told it.
            let _answer = node_with_version(&backend, &version).await;
            wake(&backend, &format!("told-{asked}")).await;
            loop {
                let frame = next_notify_frame(&mut watch.reader).await;
                if frame.client_version.is_some() {
                    assert_eq!(frame.client_version, known);
                    break;
                }
            }
            down(&backend).await;
            no_version(&mut watch, "again after its node").await;
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Until the watch hears of a version, and that it is `version`.
    async fn hears_version(watch: &mut FgConn, version: &tailscale::ClientVersion) {
        loop {
            let frame = next_notify_frame(&mut watch.reader).await;
            if let Some(heard) = frame.client_version {
                assert_eq!(*heard, *version);
                break;
            }
        }
    }

    /// A node can hear of a version and be replaced before a watch looks at it. The watch still tells
    /// of it, although control has told the next node nothing yet.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_watch_hears_of_a_version_whose_node_was_replaced() {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        let (dir, backend) = fg_backend("version-of-replaced-node").await;
        let _answer = node_with_version(&backend, &client_version("1.110.0")).await;
        let line = r#"{"cmd":"watch","initial_outgoing_files":true}"#;
        let mut watch = send_line(&backend, line).await;
        next_notify_frame(&mut watch.reader).await;
        let version = client_version("1.112.0");
        let told = tokio::sync::watch::Sender::new(Answer::Accept);
        let map = serde_json::json!({ "ClientVersion": version });
        let told_url = control_with_map(told.subscribe(), map).await;
        let silent = tokio::sync::watch::Sender::new(Answer::LoginUrl(1));
        let silent_url = control_with_map(silent.subscribe(), serde_json::json!({})).await;
        // The watch cannot look at a node in between, because that takes the lock.
        let mut be = backend.lock().await;
        for (url, hears) in [(told_url, true), (silent_url, false)] {
            be.down(crate::ipn::alwayson::Actor::Operator { reason: None })
                .await
                .unwrap();
            let dev = be.install_device_for_test(url).await;
            if hears {
                let mut versions = dev.watch_client_version();
                let heard = versions.wait_for(Option::is_some);
                let heard = tokio::time::timeout(std::time::Duration::from_secs(40), heard).await;
                heard.expect("a version in time").unwrap();
            }
        }
        drop(be);
        hears_version(&mut watch, &version).await;
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A resumed watch starts over (Go `ipn/ipnlocal/local.go:4199-4208`): a version from before the
    /// resume is in its new first frame only if it asked, and a later one still comes.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_resumed_watch_gets_a_known_version_only_if_it_asked() {
        for asked in [false, true] {
            let (dir, backend) = fg_backend(&format!("version-resumed-{asked}")).await;
            let line = format!(
                r#"{{"cmd":"watch","initial_state":true,"initial_outgoing_files":true,"initial_client_version":{asked}}}"#
            );
            let mut watch = send_line(&backend, &line).await;
            let first = next_notify_frame(&mut watch.reader).await;
            let session = first.session_id.expect("a session id");
            // Nothing wakes the watch for this node, so it hears of the version only once it resumes.
            let version = client_version("1.110.0");
            let _answer = node_with_version(&backend, &version).await;
            let resume = Request::ResumeIpnBus { session };
            let resumed = fg_connect(&backend).send(&resume).await;
            assert!(matches!(resumed, Response::Ok { .. }), "{resumed:?}");
            let again = next_notify_frame(&mut watch.reader).await;
            assert!(again.session_id.is_some(), "{again:?}");
            let wanted = asked.then(|| Box::new(version));
            assert_eq!(again.client_version, wanted, "asked: {asked}");

            let version = client_version("1.112.0");
            let down = Request::Down { reason: None };
            let down = fg_connect(&backend).send(&down).await;
            assert!(matches!(down, Response::Ok { .. }), "{down:?}");
            let _answer = node_with_version(&backend, &version).await;
            let wake = serde_json::json!({ "cmd": "set", "nickname": "awake" });
            let wake = serde_json::from_value(wake).unwrap();
            let wake = fg_connect(&backend).send(&wake).await;
            assert!(matches!(wake, Response::Ok { .. }), "{wake:?}");
            hears_version(&mut watch, &version).await;
            backend.lock().await.shutdown().await;
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// Go compares the old and the new prefs where they change (`ipn/ipnlocal/local.go:5956-5962`).
    /// A watch that looks only after both changes still hears that the checks were turned on, and
    /// hears the version before the prefs.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_watch_that_looks_late_hears_that_checks_were_turned_on() {
        let (dir, backend) = fg_backend("late-look").await;
        let version = client_version("1.110.0");
        let _answer = node_with_version(&backend, &version).await;
        let version = Some(Box::new(version));
        let with_prefs = r#"{"cmd":"watch","prefs":true}"#;
        let mut with_prefs = send_line(&backend, with_prefs).await;
        assert!(
            next_notify_frame(&mut with_prefs.reader)
                .await
                .prefs
                .is_some()
        );
        let without = r#"{"cmd":"watch","initial_outgoing_files":true}"#;
        let mut without = send_line(&backend, without).await;
        let first = next_notify_frame(&mut without.reader).await;
        assert!(first.outgoing_files.is_some());

        for node in [true, false] {
            if !node {
                let down = fg_connect(&backend)
                    .send(&Request::Down { reason: None })
                    .await;
                assert!(matches!(down, Response::Ok { .. }), "{down:?}");
            }
            {
                // No watch can read the prefs between the two changes.
                let mut be = backend.lock().await;
                set_update_check(&mut be, false).await;
                set_update_check(&mut be, true).await;
            }
            for (watch, prefs) in [(&mut with_prefs, true), (&mut without, false)] {
                loop {
                    let frame = next_notify_frame(&mut watch.reader).await;
                    if frame.client_version.is_some() {
                        assert_eq!(frame.client_version, version);
                        break;
                    }
                    // A `down` changes the prefs as well.
                    assert!(frame.prefs.is_none() || !node, "prefs first: {frame:?}");
                }
                if prefs {
                    while next_notify_frame(&mut watch.reader).await.prefs.is_none() {}
                }
            }
        }
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Control can limit a node to TCP on port 443. Then a netcheck of the daemon's own choice of
    /// address sends no UDP either, as the node's own checks (Go
    /// `wgengine/magicsock/magicsock.go:1055-1065`). An address that the operator chose is probed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_netcheck_sends_no_udp_from_a_node_limited_to_tcp_443() {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        // A STUN server that answers every request.
        let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = stun.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let (_, from) = stun.recv_from(&mut buf).await.unwrap();
                let std::net::SocketAddr::V4(addr) = from else {
                    continue;
                };
                // A binding success (RFC 5389) with one XOR-MAPPED-ADDRESS.
                let cookie = [0x21, 0x12, 0xa4, 0x42];
                let mut reply = vec![1, 1, 0, 12];
                reply.extend_from_slice(&buf[4..20]);
                reply.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
                reply.extend((addr.port() ^ 0x2112).to_be_bytes());
                let ip = addr.ip().octets();
                reply.extend(ip.iter().zip(cookie).map(|(ip, cookie)| ip ^ cookie));
                let _ = stun.send_to(&reply, from).await;
            }
        });
        for limited in [false, true] {
            let (dir, backend) = fg_backend(&format!("netcheck-443-{limited}")).await;
            let caps = if limited {
                serde_json::json!({ "only-tcp-443": null })
            } else {
                serde_json::json!({})
            };
            let map = serde_json::json!({
                "Node": {"CapMap": caps},
                "DERPMap": {"Regions": {"900": {
                    "RegionID": 900, "RegionCode": "tst", "RegionName": "Test",
                    "Nodes": [{
                        "Name": "900a", "RegionID": 900, "HostName": "derp.invalid",
                        "IPv4": "127.0.0.1", "IPv6": "none", "STUNPort": port, "DERPPort": 1,
                    }],
                }}},
            });
            let answer = tokio::sync::watch::Sender::new(Answer::Accept);
            let url = control_with_map(answer.subscribe(), map).await;
            let dev = backend.lock().await.install_device_for_test(url).await;
            tokio::time::timeout(std::time::Duration::from_secs(40), async {
                while !matches!(dev.derp_map().await, Ok(Some(_))) {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("a DERP map");
            drop(dev);
            for (bind_address, udp) in
                [(None, !limited), (Some("127.0.0.1".parse().unwrap()), true)]
            {
                let request = Request::Netcheck {
                    bind_address,
                    bind_port: None,
                };
                let report = dispatch(request, Access::ReadWrite, None, &backend).await;
                let Response::Netcheck(report) = report else {
                    panic!("no network report: {report:?}");
                };
                assert_eq!(
                    report.udp, udp,
                    "limited: {limited}, bind: {bind_address:?}"
                );
            }
            backend.lock().await.shutdown().await;
            let _ = std::fs::remove_dir_all(dir);
        }
        server.abort();
    }

    /// A watch that asked for something there is none of still gets a first frame, with the version
    /// alone, when Go's `initialBits` has its bit (`ipn/ipnlocal/local.go:4101-4107`).
    #[tokio::test]
    async fn a_first_frame_can_have_nothing_but_the_version() {
        let (dir, backend) = fg_backend("version-only").await;
        for (bit, sent) in [
            ("initial_client_version", true),
            ("peer_wireguard_state", true),
            ("suggested_exit_node", true),
            ("peer_changes", false),
            ("engine_updates", false),
        ] {
            let mut conn = send_line(&backend, &format!(r#"{{"cmd":"watch","{bit}":true}}"#)).await;
            let early = std::time::Duration::from_millis(if sent { 5000 } else { 200 });
            let mut line = String::new();
            let read = tokio::time::timeout(early, conn.reader.read_line(&mut line)).await;
            assert_eq!(read.is_ok(), sent, "{bit}: {line}");
            if sent {
                let line: serde_json::Value = serde_json::from_str(&line).unwrap();
                let only = serde_json::json!({ "kind": "notify", "version": NOTIFY_VERSION });
                assert_eq!(line, only, "{bit}");
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What was collected for the first frame does not go out on the frame that ends or suspends the
    /// watch.
    #[tokio::test]
    async fn a_watch_that_falls_behind_at_the_start_drops_its_first_frame() {
        let (dir, backend) = fg_backend("behind-at-start").await;
        for suspend in [true, false] {
            let (mut write_half, mut reader, _peer) = probed_socket_pair();
            let mut session = NotifySession::new(true).unwrap();
            session.collect_front_load();
            emit_prefs_frame(&mut write_half, &mut session, &backend)
                .await
                .unwrap();
            let end = if suspend {
                finish_suspended(&mut write_half, &mut session).await
            } else {
                finish_lagged(&mut write_half, &mut session, "behind".into()).await
            };
            end.unwrap();
            let frame = next_notify_frame(&mut reader).await;
            assert_eq!(frame.prefs, None);
            assert_eq!(frame.suspended, suspend);
            assert_eq!(frame.session_id.is_some(), suspend);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The end of a device's versions is not the end of the watch, and does not keep it busy.
    #[tokio::test]
    async fn a_watch_outlives_its_device_s_version_feed() {
        let (dir, backend) = fg_backend("client-version-end").await;
        let (mut write_half, mut reader, _peer) = probed_socket_pair();
        let (_bus, watcher, _dropped) = ScriptedBusWatcher::pair();
        let mut quiet = QuietFeeds::new();
        let outgoing = quiet.outgoing.clone();
        let watch = tokio::spawn(async move {
            let mut session = NotifySession::new(false).unwrap();
            let dev = std::sync::Weak::new();
            let mut feeds = quiet.feeds();
            feeds.versions = Some(tokio::sync::watch::channel(None).1);
            stream_epoch(
                watcher,
                &dev,
                false,
                &mut write_half,
                &mut session,
                &backend,
                feeds,
            )
            .await;
        });
        tokio::task::yield_now().await;
        let _sending = outgoing.start("nPeer", "a.txt", 3).unwrap();
        let frame = next_notify_frame(&mut reader).await;
        assert!(frame.outgoing_files.is_some());
        watch.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// When the node goes down, a watch hears `none` for each peer it last heard of in another state.
    #[test]
    fn a_device_that_goes_away_ends_the_peer_states_it_reported() {
        let states = |of: &[(&str, &str)]| crate::localapi::NotifyView {
            peer_state: Some(
                of.iter()
                    .map(|(id, state)| {
                        let view = crate::localapi::PeerStateView {
                            peer_wireguard_state: state.to_string(),
                            peer_wireguard_state_at: "2026-01-02T03:04:05Z".into(),
                        };
                        (id.to_string(), view)
                    })
                    .collect(),
            ),
            ..Default::default()
        };
        let mut session = NotifySession::new(true).unwrap();
        assert_eq!(session.end_peer_states(), None);
        session.stamp(states(&[("nA", "established"), ("nB", "handshake")]));
        session.stamp(states(&[("nB", "none")]));
        session.stamp(states(&[("nC", "expired")]));

        let gone = session.end_peer_states().expect("two states to end");
        let gone: Vec<_> = gone
            .peer_state
            .unwrap()
            .into_iter()
            .map(|(id, state)| (id, state.peer_wireguard_state))
            .collect();
        assert_eq!(
            gone,
            [("nA".into(), "none".into()), ("nC".into(), "none".into())]
        );
        assert_eq!(session.end_peer_states(), None, "said once");
    }

    /// A client keeps what it heard before it resumes, so the replayed first frame ends the peer
    /// states that are over, with a device or without one.
    #[tokio::test]
    async fn a_resumed_watch_hears_of_the_peer_states_that_are_over() {
        let states = |of: &[(&str, &str)]| crate::localapi::NotifyView {
            peer_state: Some(
                of.iter()
                    .map(|(id, state)| {
                        let view = crate::localapi::PeerStateView {
                            peer_wireguard_state: state.to_string(),
                            peer_wireguard_state_at: "2026-01-02T03:04:05Z".into(),
                        };
                        (id.to_string(), view)
                    })
                    .collect(),
            ),
            ..Default::default()
        };
        let (dir, backend) = fg_backend("resumed-peer-states").await;
        for (snapshot, wanted) in [
            (None, vec![("nA", "none"), ("nB", "none")]),
            (
                Some(states(&[("nB", "handshake"), ("nC", "established")])),
                vec![("nA", "none"), ("nB", "handshake"), ("nC", "established")],
            ),
        ] {
            let (mut write_half, mut reader, _peer) = probed_socket_pair();
            let mut session = NotifySession::new(true).unwrap();
            session.stamp(states(&[("nA", "established"), ("nB", "established")]));
            session.replay();
            session.collect_front_load();
            if let Some(view) = snapshot {
                write_notify(&mut write_half, &mut session, view)
                    .await
                    .unwrap();
            }
            send_front_load(
                &mut write_half,
                &mut session,
                &backend,
                false,
                false,
                false,
                &mut false,
            )
            .await
            .unwrap();
            let frame = next_notify_frame(&mut reader).await;
            let got = frame.peer_state.expect("peer states");
            let got: Vec<_> = got
                .iter()
                .map(|(id, state)| (id.as_str(), state.peer_wireguard_state.as_str()))
                .collect();
            assert_eq!(got, wanted);
            let left: Vec<_> = session.peer_states.iter().map(String::as_str).collect();
            let live = wanted.iter().filter(|(_, state)| *state != "none");
            assert_eq!(left, live.map(|(id, _)| *id).collect::<Vec<_>>());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The outgoing-file list goes to every masked watch when it changes, and first of all, also when
    /// empty, to one that asked for it. A resumed watch gets it again.
    #[tokio::test]
    async fn outgoing_files_reach_masked_watches_and_are_front_loaded_on_request() {
        for front_load in [true, false] {
            let (dir, backend) = fg_backend(&format!("outgoing-{front_load}")).await;
            let outgoing = backend.lock().await.outgoing_files();
            let (mut write_half, mut reader, _peer) = probed_socket_pair();
            let resume = Arc::new(tokio::sync::Notify::new());
            let watch = tokio::spawn({
                let (backend, resume) = (backend.clone(), resume.clone());
                async move {
                    // Prefs, and the outgoing files when asked for.
                    stream_notify(
                        &mut write_half,
                        &backend,
                        NotifySession::new(false).unwrap(),
                        false,
                        false,
                        true,
                        false,
                        false,
                        false,
                        false,
                        false,
                        false,
                        false,
                        false,
                        front_load,
                        EngineFeeds::default(),
                        Some(resume),
                    )
                    .await
                }
            });
            let first = next_notify_frame(&mut reader).await;
            assert!(first.prefs.is_some());
            assert_eq!(first.outgoing_files, front_load.then(Vec::new));

            let sending = outgoing.start("nPeer", "a.txt", 3).unwrap();
            let files = next_notify_frame(&mut reader).await.outgoing_files.unwrap();
            assert_eq!((files.len(), files[0].finished), (1, false));
            sending.end(3, true);
            let files = next_notify_frame(&mut reader).await.outgoing_files.unwrap();
            assert!(files[0].succeeded, "{files:?}");

            resume.notify_one();
            let again = next_notify_frame(&mut reader).await;
            assert!(again.prefs.is_some());
            assert_eq!(again.outgoing_files, front_load.then_some(files));
            watch.abort();
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// The epoch loop of a device forwards the list too.
    #[tokio::test]
    async fn outgoing_files_reach_a_watch_with_a_device() {
        let (dir, backend) = fg_backend("outgoing-epoch").await;
        let (mut write_half, mut reader, _peer) = probed_socket_pair();
        let (_bus, watcher, _dropped) = ScriptedBusWatcher::pair();
        let mut feeds = QuietFeeds::new();
        let outgoing = feeds.outgoing.clone();
        let watch = tokio::spawn(async move {
            let mut session = NotifySession::new(false).unwrap();
            let dev = std::sync::Weak::new();
            let feeds = feeds.feeds();
            stream_epoch(
                watcher,
                &dev,
                false,
                &mut write_half,
                &mut session,
                &backend,
                feeds,
            )
            .await;
        });
        let _sending = outgoing.start("nPeer", "a.txt", 3).unwrap();
        let files = next_notify_frame(&mut reader).await.outgoing_files.unwrap();
        assert_eq!(files[0].name, "a.txt");
        watch.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A device that cannot register gives no bus to watch. The list still arrives, front-load
    /// included.
    #[tokio::test]
    async fn outgoing_files_reach_a_watch_whose_device_has_no_bus() {
        let (dir, backend) = fg_backend("outgoing-no-bus").await;
        let outgoing = {
            let mut be = backend.lock().await;
            be.install_unregistered_device_for_test().await;
            be.outgoing_files()
        };
        let sending = outgoing.start("nPeer", "a.txt", 3).unwrap();
        let (mut write_half, mut reader, _peer) = probed_socket_pair();
        let watch = tokio::spawn({
            let backend = backend.clone();
            async move {
                stream_notify(
                    &mut write_half,
                    &backend,
                    NotifySession::new(false).unwrap(),
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    true,
                    EngineFeeds::default(),
                    None,
                )
                .await
            }
        });
        // Health frames of the device may come in between.
        let mut next_files = async || loop {
            if let Some(files) = next_notify_frame(&mut reader).await.outgoing_files {
                return files;
            }
        };
        assert!(!next_files().await[0].finished);
        drop(sending);
        let file = next_files().await.remove(0);
        assert!(file.finished && !file.succeeded, "{file:?}");
        watch.abort();
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A watch of a node that has never registered gets the login URL, the second one too when the
    /// first is gone, and then the state after the login.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_watch_of_a_node_without_a_login_gets_each_login_url() {
        use crate::ipn::late_start_tests::{Answer, control};
        let (dir, backend) = fg_backend("watch-login-url").await;
        let answer = tokio::sync::watch::Sender::new(Answer::LoginUrl(1));
        let url = control(answer.subscribe()).await;
        backend.lock().await.install_device_for_test(url).await;
        let (mut write_half, mut reader, _peer) = probed_socket_pair();
        let watch = tokio::spawn({
            let backend = backend.clone();
            async move {
                stream_notify(
                    &mut write_half,
                    &backend,
                    NotifySession::new(true).unwrap(),
                    true,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    EngineFeeds::default(),
                    None,
                )
                .await
            }
        });
        let mut next = async |wanted: &dyn Fn(&crate::localapi::NotifyView) -> bool| loop {
            let frame = tokio::time::timeout(
                std::time::Duration::from_secs(40),
                next_notify_frame(&mut reader),
            )
            .await
            .expect("a frame");
            if wanted(&frame) {
                return;
            }
        };
        for n in [1, 2] {
            answer.send_replace(Answer::LoginUrl(n));
            let url = format!("https://login.example/a/{n}");
            next(&|frame| frame.browse_to_url.as_deref() == Some(&url)).await;
        }
        answer.send_replace(Answer::Accept);
        next(&|frame| frame.state.as_deref() == Some("Running")).await;
        watch.abort();
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The network map that control sent, through each verb that shows a part of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_netmap_verbs_answer_from_controls_map() {
        use crate::ipn::late_start_tests::{Answer, control_with_map};
        use serde_json::json;
        let (dir, backend) = fg_backend("netmap-verbs").await;
        let ask = async |request| dispatch(request, Access::ReadOnly, None, &backend).await;
        let error = |r: Response| match r {
            Response::Error { message } => message,
            other => panic!("not an error: {other:?}"),
        };
        // Without a node: Go's `null` map, its 404 and its "no netmap".
        let none = ask(Request::DerpMap).await;
        assert!(
            matches!(none, Response::DerpMap { derp_map: None }),
            "{none:?}"
        );
        assert_eq!(
            error(ask(Request::UserProfile { id: 7 }).await),
            "no user with that UserID"
        );
        let netmap =
            async || dispatch(Request::DebugNetmap, Access::ReadWrite, None, &backend).await;
        assert_eq!(error(netmap().await), "no netmap");
        let knobs = async || {
            let request = Request::DebugControlKnobs;
            match dispatch(request, Access::ReadWrite, None, &backend).await {
                Response::ControlKnobs { knobs } => knobs,
                other => panic!("no knobs: {other:?}"),
            }
        };
        // Go's zero knobs: all off, and one that control did not say.
        let mut wanted = knobs().await;
        assert_eq!(wanted.len(), 27);
        assert_eq!(wanted.insert("OneCGNAT".into(), Some(false)), Some(None));
        assert!(wanted.values().all(|on| *on == Some(false)), "{wanted:?}");
        let route_check = async |probe| {
            let timeout_ms = Some(20);
            match ask(Request::RouteCheck { probe, timeout_ms }).await {
                Response::RouteCheck { report } => report,
                other => panic!("no report: {other:?}"),
            }
        };
        assert_eq!(route_check(true).await, None);

        let region = json!({
            "RegionID": 900, "RegionCode": "tst", "RegionName": "Test", "Latitude": 40.5,
            "Nodes": [{
                "Name": "900a", "RegionID": 900, "HostName": "derp.invalid", "IPv4": "127.0.0.1",
                "IPv6": "none", "STUNPort": -1, "DERPPort": 1, "CanPort80": true,
            }],
        });
        let user = json!({
            "ID": 7, "LoginName": "alice@example.com", "DisplayName": "Alice",
            "ProfilePicURL": "https://example.com/a.png", "Groups": ["group:eng"],
        });
        let peer = json!({
            "ID": 2, "StableID": "nPEER", "Name": "peer.tail.ts.net.", "User": 7,
            "Key": format!("nodekey:{}", "11".repeat(32)),
            "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32", "10.1.0.0/16"],
            "Online": false, "Tags": ["tag:a"], "MachineAuthorized": true,
            "Hostinfo": {"OS": "linux", "Hostname": "peer"},
        });
        // A second router of the same route, so that a probe has something to ask.
        let mut router = peer.clone();
        router["ID"] = 3.into();
        router["StableID"] = "nPEER2".into();
        router["Name"] = "peer2.tail.ts.net.".into();
        router["Key"] = format!("nodekey:{}", "22".repeat(32)).into();
        router["Addresses"] = json!(["100.64.0.3/32"]);
        router["AllowedIPs"] = json!(["100.64.0.3/32", "10.1.0.0/16"]);
        let answer = tokio::sync::watch::Sender::new(Answer::LoginUrl(1));
        let map = json!({
            "DERPMap": {"Regions": {"900": region}},
            "UserProfiles": [user],
            "Peers": [peer, router],
            "Domain": "example.com",
            "Node": {"CapMap": {"silent-disco": null, "one-cgnat?v=true": null}},
        });
        let url = control_with_map(answer.subscribe(), map).await;
        backend.lock().await.install_device_for_test(url).await;
        // A node that waits for a login has no network map, and that is no error.
        let mut off = wanted.clone();
        off.insert("OneCGNAT".into(), None);
        assert_eq!(knobs().await, off);
        answer.send_replace(Answer::Accept);
        // The parts of a new map come from different places: this node first, then the peers, the users
        // and the domain together, and the DERP map on its own.
        let netmap = tokio::time::timeout(std::time::Duration::from_secs(40), async {
            loop {
                if let Response::Netmap { netmap } = netmap().await
                    && !netmap["Domain"].is_null()
                    && !netmap["DERPMap"].is_null()
                {
                    return netmap;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a netmap");

        let Response::DerpMap { derp_map } = ask(Request::DerpMap).await else {
            panic!("no DERP map");
        };
        let derp_map = serde_json::to_value(derp_map).unwrap();
        assert_eq!(derp_map, json!({"Regions": {"900": region}}));
        let Response::UserProfile(profile) = ask(Request::UserProfile { id: 7 }).await else {
            panic!("no profile");
        };
        assert_eq!(serde_json::to_value(profile).unwrap(), user);
        for (id, text) in [
            (0, "invalid 'id' parameter"),
            (-1, "invalid 'id' parameter"),
            (8, "no user with that UserID"),
        ] {
            assert_eq!(error(ask(Request::UserProfile { id }).await), text, "{id}");
        }

        assert_eq!(netmap["Domain"], "example.com");
        assert_eq!(netmap["DERPMap"], derp_map);
        assert_eq!(netmap["UserProfiles"], json!({"7": user}));
        assert_eq!(netmap["SelfNode"]["Name"], "node1.tail.ts.net.");
        assert_eq!(netmap["NodeKey"], netmap["SelfNode"]["Key"]);
        assert_eq!(netmap["Peers"], json!([peer, router]));

        for on in ["SilentDisco", "OneCGNAT"] {
            wanted.insert(on.into(), Some(true));
        }
        assert_eq!(knobs().await, wanted);

        // A netcheck that a client asks for leaves the node's own report alone, which it goes by for
        // its home region and its exit-node suggestions.
        let last_report = async || {
            let dev = backend.lock().await.device_handle().unwrap();
            dev.last_netcheck_report().map(|report| report.now)
        };
        let own = tokio::time::timeout(std::time::Duration::from_secs(40), async {
            loop {
                if let Some(own) = last_report().await {
                    return own;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a report of the node's own");

        // The map's only DERP region does not answer.
        let bind_address = Some("127.0.0.1".parse().unwrap());
        for (bind_address, bind_port) in [(None, None), (bind_address, Some(0))] {
            let request = Request::Netcheck {
                bind_address,
                bind_port,
            };
            let Response::Netcheck(report) =
                dispatch(request, Access::ReadWrite, None, &backend).await
            else {
                panic!("no network report");
            };
            assert!(!report.udp && report.preferred_derp == 0, "{report:?}");
            assert!(report.region_latency.is_empty(), "{report:?}");
        }
        assert_eq!(
            last_report().await,
            Some(own),
            "the node's own report changed"
        );
        // An address of no interface here.
        let request = Request::Netcheck {
            bind_address: Some("192.0.2.1".parse().unwrap()),
            bind_port: None,
        };
        let text = error(dispatch(request, Access::ReadWrite, None, &backend).await);
        assert!(
            text.starts_with("netcheck: failed to bind probe socket"),
            "{text}"
        );

        // The node uses no IPv6, so nothing can go out from an IPv6 address.
        for bind_port in [None, Some(0)] {
            let request = Request::Netcheck {
                bind_address: Some("::1".parse().unwrap()),
                bind_port,
            };
            let text = error(dispatch(request, Access::ReadWrite, None, &backend).await);
            assert!(text.contains("::1") && text.contains("IPv6"), "{text}");
        }

        // Control does not switch the background check on, so only a probe makes a report. No
        // router answers.
        assert_eq!(route_check(false).await, None);
        let report = route_check(true).await.expect("a report after the probe");
        assert_eq!(report.reachable, []);
        assert_eq!(route_check(false).await, Some(report));

        let cert = ask(Request::CertStatus {
            domain: "me.tail.ts.net".into(),
        })
        .await;
        if cfg!(feature = "acme") {
            assert!(
                matches!(&cert, Response::CertStatus(status) if status.missing && !status.valid),
                "{cert:?}"
            );
        } else {
            assert_eq!(error(cert), "feature not included in this build");
        }
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A reader that stops reading while the health frame after a bus event is written: the write
    /// waits, and a `down` in that time must still get the device for itself.
    #[tokio::test]
    async fn a_stalled_health_write_does_not_hold_the_device() {
        use std::io::Read as _;
        let (dir, backend) = fg_backend("stalled-health").await;
        let dev = {
            let mut be = backend.lock().await;
            be.install_unregistered_device_for_test().await
        };
        let epoch_dev = Arc::downgrade(&dev);
        drop(dev);

        let mut running = tailscale::Notify::default();
        running.state = Some(tailscale::DeviceState::Running);
        let mut session = NotifySession::new(false).expect("session");
        let view = session.stamp(project_notify(running.clone(), None).expect("a state frame"));
        let mut state_frame = serde_json::to_vec(&Response::Notify(view)).unwrap();
        state_frame.push(b'\n');
        let (mut write_half, _reader, mut client) = probed_socket_pair();
        // tokio tries a write only after it has seen the socket writable, and a nearly full socket
        // is not reported as such. So let it see the empty socket first, then fill it.
        write_half.writable().await.unwrap();
        let filled = fill_that_leaves_room_for_one(&state_frame);
        {
            use std::os::fd::AsFd as _;
            let fd = write_half.as_ref().as_fd().try_clone_to_owned().unwrap();
            assert!(fill_socket(&fd.into(), filled));
        }

        let (tx, watcher, _dropped) = ScriptedBusWatcher::pair();
        let task = tokio::spawn({
            let backend = backend.clone();
            async move {
                let mut feeds = QuietFeeds::new();
                // Any baseline that is not the device's own health makes the next event send one.
                let mut baseline = tailscale::HealthState::default();
                baseline.warnings.insert(
                    "gone".to_string(),
                    tailscale::UnhealthyState {
                        warnable_code: "gone".into(),
                        severity: tailscale::Severity::Low,
                        title: String::new(),
                        text: "gone".into(),
                        broken_since: None,
                        args: Default::default(),
                        depends_on: Vec::new(),
                        impacts_connectivity: false,
                        primary_action: None,
                        etag: String::new(),
                    },
                );
                feeds.last_health = Some(baseline);
                stream_epoch(
                    watcher,
                    &epoch_dev,
                    false,
                    &mut write_half,
                    &mut session,
                    &backend,
                    feeds.feeds(),
                )
                .await;
            }
        });
        tx.send(Ok(Some(running))).unwrap();
        // The task starts the health write in the same poll that finished the state frame's.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while unread_bytes(&client) < filled + state_frame.len() {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the state frame must go out");

        // What the client has not read yet ends with the state frame and no whole health frame, so
        // the task is waiting in the health write.
        let mut unread = Vec::new();
        let mut buf = [0u8; 4096];
        let weak = {
            let be = backend.lock().await;
            Arc::downgrade(&be.device_handle().unwrap())
        };
        assert!(!task.is_finished(), "the health write must be waiting");
        backend
            .lock()
            .await
            .down(crate::ipn::alwayson::Actor::Operator { reason: None })
            .await
            .unwrap();
        assert!(
            weak.upgrade().is_none(),
            "a stalled watcher must not keep the engine alive past a down"
        );
        while let Ok(n @ 1..) = client.read(&mut buf) {
            unread.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8(unread).unwrap();
        let (_, after) = text
            .split_once(std::str::from_utf8(&state_frame).unwrap())
            .expect("the state frame went out before the health write");
        assert!(!after.contains('\n'), "the health frame was not stalled");
        task.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Go `ipn/ipnlocal/local.go:4451-4459`: when a watcher lags while a lifecycle tick is also
    /// ready, the lifecycle turnover must probe the retiring watcher once so scheduler choice
    /// cannot mask the lag error as a normal reattach. Pending, closed, and ordinary-data retiring
    /// watchers must still reattach promptly without false lag.
    #[tokio::test]
    async fn lifecycle_turnover_probes_retiring_watcher_for_prearmed_lag() {
        // 64 rounds defeat `tokio::select!` random branch choice: every single round with both
        // `life` and `Err(lag)` ready must report `Lagged`, never `Reattach`.
        for round in 0..64 {
            let (tx, mut watcher, _dropped) = ScriptedBusWatcher::pair();
            let (life_tx, mut life) = tokio::sync::watch::channel(0u64);
            let (_prefs_tx, mut prefs) = tokio::sync::watch::channel(PrefsTick::default());
            let (_policy_tx, mut policy) = tokio::sync::watch::channel(());
            let (_sugg_tx, mut sugg) = tokio::sync::watch::channel(String::new());

            tx.send(Err(LAG_MESSAGE.to_string())).unwrap();
            life_tx.send(1).unwrap();

            let ev = next_notify_loop_event(
                &mut watcher,
                &mut life,
                &mut prefs,
                &mut policy,
                &mut sugg,
                false,
            )
            .await;
            match ev {
                NotifyLoopEvent::Lagged(msg) => assert_eq!(msg, LAG_MESSAGE),
                other => {
                    panic!("round {round}: expected Lagged on pre-armed turnover, got {other:?}")
                }
            }
        }

        // Direct probe checks for all four retiring-watcher states.
        // 1. Lagged -> Some(LAG_MESSAGE)
        let (tx, mut lagged_w, _) = ScriptedBusWatcher::pair();
        tx.send(Err(LAG_MESSAGE.to_string())).unwrap();
        assert_eq!(
            probe_retiring_watcher_lag(&mut lagged_w).await.as_deref(),
            Some(LAG_MESSAGE)
        );

        // 2. Pending (no message sent, sender still open) -> None immediately
        let (_tx, mut pending_w, _) = ScriptedBusWatcher::pair();
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                probe_retiring_watcher_lag(&mut pending_w),
            )
            .await
            .expect("pending probe must not block"),
            None
        );

        // 3. Closed (Ok(None)) -> None (no false lag)
        let (tx, mut closed_w, _) = ScriptedBusWatcher::pair();
        drop(tx);
        assert_eq!(probe_retiring_watcher_lag(&mut closed_w).await, None);

        // 4. Ordinary notification from superseded epoch -> None (discarded, no false lag)
        let (tx, mut data_w, _) = ScriptedBusWatcher::pair();
        let mut n = tailscale::Notify::default();
        n.state = Some(tailscale::DeviceState::Running);
        tx.send(Ok(Some(n))).unwrap();
        assert_eq!(probe_retiring_watcher_lag(&mut data_w).await, None);

        // 5. Lifecycle sender dropped -> Shutdown (no false lag)
        let (_tx, mut w, _) = ScriptedBusWatcher::pair();
        let (life_tx, mut life) = tokio::sync::watch::channel(0u64);
        let (_prefs_tx, mut prefs) = tokio::sync::watch::channel(PrefsTick::default());
        let (_policy_tx, mut policy) = tokio::sync::watch::channel(());
        let (_sugg_tx, mut sugg) = tokio::sync::watch::channel(String::new());
        drop(life_tx);
        let ev =
            next_notify_loop_event(&mut w, &mut life, &mut prefs, &mut policy, &mut sugg, false)
                .await;
        assert!(matches!(ev, NotifyLoopEvent::Shutdown));
    }

    /// When lag arrives as the very first frame, the watch is over before it began: the terminal
    /// frame is the only frame, carries `version` and `error` and no session id (it keys nothing),
    /// and no status snapshot or other data goes out before it. Covers both production first-frame
    /// paths: the owed `initial_status` snapshot (`recv_first_frame`) and the epoch loop a
    /// foreground `serve` watch (`initial_state` only) reads its id from (`stream_epoch`).
    #[tokio::test]
    async fn lag_at_the_first_frame_ends_the_watch_without_a_session_id_or_snapshot() {
        let only_lag = serde_json::json!({
            "kind": "notify",
            "version": NOTIFY_VERSION,
            "error": LAG_MESSAGE,
        });

        // The `initial_status` path: watcher and device both dropped before the write.
        let (mut write_half, mut reader, peer) = probed_socket_pair();
        let (watcher_probe, watcher_unread) = DropProbe::new(&peer);
        let (dev_probe, dev_unread) = DropProbe::new(&peer);
        let (tx, watcher, _dropped) = ScriptedBusWatcher::pair();
        tx.send(Err(LAG_MESSAGE.to_string())).unwrap();
        let mut session = NotifySession::new(true).expect("session");
        let first = recv_first_frame(
            watcher.with_probe(watcher_probe),
            dev_probe,
            &mut write_half,
            &mut session,
            false,
        )
        .await;
        assert!(
            matches!(first, FirstFrameOutcome::Done),
            "a lagged first frame ends the watch"
        );
        assert_eq!(
            session.pending_id(),
            None,
            "the unsent id is never handed out later"
        );
        drop(write_half);
        let line = read_notify_line_or_eof(&mut reader)
            .await
            .expect("terminal frame");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed, only_lag);
        assert_eq!(read_notify_line_or_eof(&mut reader).await, None);
        assert_eq!(
            *watcher_unread.lock().unwrap(),
            Some(0),
            "watcher dropped first"
        );
        assert_eq!(*dev_unread.lock().unwrap(), Some(0), "device dropped first");

        // The foreground `serve` path: the first frame of the epoch loop.
        let (dir, backend) = fg_backend("lag-first").await;
        let (write_half, mut reader, peer) = probed_socket_pair();
        let (probe, unread) = DropProbe::new(&peer);
        let (tx, watcher, _dropped) = ScriptedBusWatcher::pair();
        tx.send(Err(LAG_MESSAGE.to_string())).unwrap();
        let task = spawn_epoch(watcher.with_probe(probe), write_half, backend.clone());
        let line = read_notify_line_or_eof(&mut reader)
            .await
            .expect("terminal frame");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(
            parsed, only_lag,
            "no session id on a watch that never began"
        );
        assert_eq!(read_notify_line_or_eof(&mut reader).await, None);
        assert!(task.await.expect("join"), "a lag ends the watch");
        assert_eq!(*unread.lock().unwrap(), Some(0), "watcher dropped first");

        // Peer already closed before the terminal write -> the watch still ends promptly.
        let (write_half, reader, peer) = probed_socket_pair();
        drop(reader);
        drop(peer);
        let (tx, watcher, _dropped) = ScriptedBusWatcher::pair();
        tx.send(Err(LAG_MESSAGE.to_string())).unwrap();
        let task = spawn_epoch(watcher, write_half, backend);
        let done = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("a lag on a closed peer must not hang")
            .expect("join");
        assert!(done);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A permanent registration error (`DeviceState::NeedsLogin` / `RegistrationError`) rides
    /// `NotifyView::error` alongside `state: Some("NeedsLogin")` and does NOT end the watch,
    /// unlike the state-less lag terminal frame.
    #[test]
    fn registration_error_frame_is_distinct_from_lag_frame() {
        let mut reg_err = tailscale::Notify::default();
        reg_err.state = Some(tailscale::DeviceState::Failed(
            tailscale::RegistrationError::KeyExpired,
        ));
        let view = project_notify(reg_err, None).expect("projected registration error");
        assert_eq!(view.state.as_deref(), Some("NeedsLogin"));
        assert!(
            view.error.is_some(),
            "permanent registration error carries both state and error: {view:?}"
        );
    }

    /// The handle is gone once the helper returns, even while its result (an `nc` splice's stream) is
    /// still alive and in use.
    #[tokio::test]
    async fn released_after_hands_the_device_back_while_the_result_lives() {
        let dev = Arc::new(7u32);
        let probe = Arc::downgrade(&dev);
        let (back, held) = released_after(dev, async |d| {
            assert!(probe.upgrade().is_some(), "held during the call");
            Box::new(*d + 1) // a result that owns its data, like a connected stream
        })
        .await;
        assert_eq!(*held, 8);
        assert!(
            back.upgrade().is_none(),
            "nothing keeps the device while the result lives"
        );
    }

    /// A publish parked on the backend lock (a teardown holds it while it stops the device) must not
    /// be holding the device it waits behind.
    #[tokio::test]
    async fn a_front_load_waiting_for_the_lock_does_not_hold_the_device() {
        let dev = Arc::new(7u32);
        let lock = Arc::new(Mutex::new(()));
        let teardown = lock.lock().await;
        let (weak, answer) = released_after(dev, async |d| *d).await;
        let waiter = {
            let lock = lock.clone();
            tokio::spawn(async move {
                let _g = lock.lock().await;
                answer
            })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished(), "the publish is parked on the lock");
        assert!(
            weak.upgrade().is_none(),
            "nothing holds the device while the publish waits"
        );
        drop(teardown);
        assert_eq!(waiter.await.unwrap(), 7);
    }

    #[tokio::test]
    async fn file_list_wait_zero_or_absent_does_not_use_stream_permit() {
        // With 0 stream permits available, non-blocking `file_list` (absent or `wait_sec: 0`,
        // matching Go `feature/taildrop/localapi.go:421` `s != "0"`) must bypass the stream pool
        // and reach `dispatch` (returning "node is not up" on a down backend, not stream-cap).
        let (backend, dir) = down_backend("file-list-no-wait").await;
        let (client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_conn(
            server,
            Access::ReadWrite,
            None,
            backend,
            Arc::new(ConnPool::new(0, 0)),
            Arc::new(Notify::new()),
        ));
        let mut peer = BufReader::new(client);
        for req in [
            r#"{"cmd":"file_list"}"#,
            r#"{"cmd":"file_list","wait_sec":0}"#,
        ] {
            peer.get_mut()
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            let mut line = String::new();
            tokio::time::timeout(std::time::Duration::from_secs(5), peer.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                line, "{\"kind\":\"error\",\"message\":\"node is not up\"}\n",
                "{req}"
            );
        }
        drop(peer);
        task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn file_list_wait_rejects_when_stream_cap_reached() {
        // Waiting `file_list` (`wait_sec > 0`) draws from `stream_limit` after auth, so an
        // exhausted stream cap returns the stream-cap error instead of blocking.
        let (backend, dir) = down_backend("file-list-stream-cap").await;
        let (client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_conn(
            server,
            Access::ReadWrite,
            None,
            backend,
            Arc::new(ConnPool::new(0, 0)),
            Arc::new(Notify::new()),
        ));
        let mut peer = BufReader::new(client);
        peer.get_mut()
            .write_all(b"{\"cmd\":\"file_list\",\"wait_sec\":60}\n")
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), peer.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            line,
            "{\"kind\":\"error\",\"message\":\"too many concurrent watch/nc streams; try again\"}\n"
        );
        drop(peer);
        task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn file_list_wait_returns_files_on_arrival() {
        let (_client, server) = UnixStream::pair().unwrap();
        let (reader, _writer) = server.into_split();
        let mut reader = BufReader::new(reader);
        let outcome = await_file_list_response(
            &mut reader,
            async {
                Ok::<_, &str>(vec![crate::localapi::WaitingFileReport {
                    name: "hello.txt".into(),
                    size: 5,
                }])
            },
            60,
        )
        .await;
        match outcome {
            FileWaitOutcome::Reply(resp) => match *resp {
                Response::Files { files } => {
                    assert_eq!(files.len(), 1);
                    assert_eq!(files[0].name, "hello.txt");
                    assert_eq!(files[0].size, 5);
                }
                other => panic!("expected Response::Files with hello.txt, got {other:?}"),
            },
            FileWaitOutcome::ClientDisconnected => {
                panic!("expected Response::Files with hello.txt")
            }
        }
    }

    #[tokio::test]
    async fn file_list_wait_returns_empty_list_on_deadline_expiry() {
        // Go `feature/taildrop/localapi.go:432-435`: deadline expiry returns 200 with an empty
        // file list, NOT an error.
        let (_client, server) = UnixStream::pair().unwrap();
        let (reader, _writer) = server.into_split();
        let mut reader = BufReader::new(reader);
        let outcome = await_file_list_response_with_timeout(
            &mut reader,
            std::future::pending::<
                std::result::Result<Vec<crate::localapi::WaitingFileReport>, &str>,
            >(),
            std::time::Duration::ZERO,
        )
        .await;
        match outcome {
            FileWaitOutcome::Reply(resp) => match *resp {
                Response::Files { files } => {
                    assert!(files.is_empty(), "expected empty list on deadline expiry");
                }
                other => panic!("expected empty Response::Files on timeout, got {other:?}"),
            },
            FileWaitOutcome::ClientDisconnected => {
                panic!("expected empty Response::Files on timeout")
            }
        }
    }

    /// Input that the client sent ahead hides its end of file, but not that it left.
    #[tokio::test]
    async fn a_client_that_sent_more_and_left_has_hung_up() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let (reader, _writer) = server.into_split();
        let mut reader = BufReader::new(reader);
        client.write_all(b"\n").await.unwrap();
        reader.fill_buf().await.unwrap();
        {
            let gone = client_hung_up(&mut reader);
            tokio::pin!(gone);
            tokio::select! {
                biased;
                () = &mut gone => panic!("the client is still there"),
                () = std::future::ready(()) => {}
            }
            drop(client);
            tokio::time::timeout(std::time::Duration::from_secs(10), gone)
                .await
                .expect("the hang-up must be seen");
        }
        assert_eq!(reader.buffer(), b"\n", "the input stays for the next read");
    }

    #[tokio::test]
    async fn file_list_wait_returns_error_on_store_failure() {
        // Go `feature/taildrop/localapi.go:432-434`: non-timeout store error returns an error.
        let (_client, server) = UnixStream::pair().unwrap();
        let (reader, _writer) = server.into_split();
        let mut reader = BufReader::new(reader);
        let outcome = await_file_list_response(
            &mut reader,
            async { Err::<Vec<crate::localapi::WaitingFileReport>, _>("taildrop disabled") },
            60,
        )
        .await;
        match outcome {
            FileWaitOutcome::Reply(resp) => match *resp {
                Response::Error { message } => {
                    assert!(
                        message.contains("taildrop disabled"),
                        "unexpected error message: {message}"
                    );
                }
                other => panic!("expected Response::Error on store failure, got {other:?}"),
            },
            FileWaitOutcome::ClientDisconnected => {
                panic!("expected Response::Error on store failure")
            }
        }
    }

    #[tokio::test]
    async fn file_list_wait_cancels_on_client_disconnect_and_drops_waiter() {
        let (client, server) = UnixStream::pair().unwrap();
        let (reader, _writer) = server.into_split();
        let mut reader = BufReader::new(reader);
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();

        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        // The guard exists before the future does, so the drop signal fires even when `select!`
        // sees the EOF first and drops `wait_fut` without ever polling it.
        let guard = DropSignal(Some(dropped_tx));
        let wait_fut = async move {
            let _guard = guard;
            std::future::pending::<
                std::result::Result<Vec<crate::localapi::WaitingFileReport>, &str>,
            >()
            .await
        };

        let task =
            tokio::spawn(
                async move { await_file_list_response(&mut reader, wait_fut, 3600).await },
            );

        // Closing the client socket must cancel the wait and drop `wait_fut` promptly.
        drop(client);
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, FileWaitOutcome::ClientDisconnected));
        tokio::time::timeout(std::time::Duration::from_secs(5), dropped_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn file_list_wait_keeps_a_request_sent_behind_it() {
        // A client may send its next request on the same socket while a `file_list` wait is open.
        // That line must still be there for the connection loop once the wait replies.
        let (client, server) = UnixStream::pair().unwrap();
        let (reader, _writer) = server.into_split();
        let mut reader = BufReader::new(reader);
        let (_client_read, mut client_write) = client.into_split();
        let (files_tx, files_rx) = tokio::sync::oneshot::channel::<()>();
        let wait_fut = async move {
            let _ = files_rx.await;
            Ok::<_, &str>(vec![crate::localapi::WaitingFileReport {
                name: "a.txt".into(),
                size: 1,
            }])
        };
        let task = tokio::spawn(async move {
            let outcome = await_file_list_response(&mut reader, wait_fut, 60).await;
            (outcome, reader)
        });
        client_write
            .write_all(b"{\"cmd\":\"status\"}\n")
            .await
            .unwrap();
        // Let the wait see the pipelined bytes before the file arrives.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        files_tx.send(()).unwrap();
        let (outcome, mut reader) = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, FileWaitOutcome::Reply(_)));
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_line(&mut line),
        )
        .await
        .expect("the pipelined request must still be buffered")
        .unwrap();
        assert_eq!(line, "{\"cmd\":\"status\"}\n");
        drop(client_write);
    }

    #[tokio::test]
    async fn dropping_an_unpolled_file_list_wait_aborts_the_backend_task() {
        // The client can hang up before the wait future is first polled; dropping it then must
        // still abort the backend task.
        let (_tx, rx) = tokio::sync::oneshot::channel::<
            std::result::Result<Vec<tailscale::WaitingFile>, &str>,
        >();
        let task = tokio::spawn(std::future::pending::<()>());
        drop(backend_taildrop_wait(rx, task.abort_handle()));
        let joined = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .unwrap();
        assert!(joined.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn file_list_wait_ends_empty_when_backend_stops_the_wait() {
        // `stop_device` shuts down the backend-owned wait task before it stops the device, which
        // drops its reply sender: the client gets an empty list and re-queries, like a deadline.
        let mut tasks = tokio::task::JoinSet::new();
        let (tx, rx) = tokio::sync::oneshot::channel::<
            std::result::Result<Vec<tailscale::WaitingFile>, &str>,
        >();
        let abort = tasks.spawn(async move {
            let _tx = tx;
            std::future::pending::<()>().await;
        });
        let wait = tokio::spawn(backend_taildrop_wait(rx, abort));
        tasks.shutdown().await;
        let files = tokio::time::timeout(std::time::Duration::from_secs(5), wait)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(files.is_empty());
    }

    #[tokio::test]
    async fn dropping_the_file_list_wait_aborts_the_backend_task() {
        // A deadline or a client disconnect drops the reply future; the backend task (and its
        // device `Arc`) must go with it rather than park until a file arrives.
        let (_tx, rx) = tokio::sync::oneshot::channel::<
            std::result::Result<Vec<tailscale::WaitingFile>, &str>,
        >();
        let task = tokio::spawn(std::future::pending::<()>());
        let wait = backend_taildrop_wait(rx, task.abort_handle());
        let outcome = tokio::time::timeout(std::time::Duration::ZERO, wait).await;
        assert!(outcome.is_err(), "the wait must still be pending");
        let joined = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .unwrap();
        assert!(joined.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn dispatch_cheap_verbs_matches_go_parity() {
        let dir = std::env::temp_dir().join(format!("tailnetd-cheap-verbs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));

        // Status with `peers: false` succeeds for ReadOnly and returns empty peers.
        let st = dispatch(
            Request::Status { peers: false },
            Access::ReadOnly,
            None,
            &backend,
        )
        .await;
        assert!(matches!(st, Response::Status(s) if s.peers.is_empty()));

        // `set-dns` is write-gated with Go's exact `"access denied"` message, and reports
        // `"node is not up"` when authorized while stopped.
        let denied = dispatch(
            Request::SetDns {
                name: "_acme-challenge.node.example.ts.net".into(),
                value: "tok".into(),
            },
            Access::ReadOnly,
            None,
            &backend,
        )
        .await;
        assert!(matches!(denied, Response::Error { message } if message == "access denied"));

        let down = dispatch(
            Request::SetDns {
                name: "_acme-challenge.node.example.ts.net".into(),
                value: "tok".into(),
            },
            Access::ReadWrite,
            None,
            &backend,
        )
        .await;
        // Go answers `feature.ErrUnavailable` before the connection check in a build without ACME.
        let want = if cfg!(feature = "acme") {
            "node is not up"
        } else {
            "feature not included in this build"
        };
        assert!(matches!(down, Response::Error { message } if message == want));

        // `cert-domains` is read-only and returns an empty list when no netmap exists yet (Go
        // `ipn/localapi/localapi.go:1136-1142`).
        let domains = dispatch(Request::CertDomains, Access::ReadOnly, None, &backend).await;
        assert!(matches!(domains, Response::CertDomains { domains } if domains.is_empty()));

        // `debug-optional-features` is read-only and works while stopped.
        let feats = dispatch(
            Request::DebugOptionalFeatures,
            Access::ReadOnly,
            None,
            &backend,
        )
        .await;
        assert!(matches!(feats, Response::OptionalFeatures(_)));

        // `check-prefs` with a full `Prefs` validates Go's `badhostname.tailscale.` sentinel and
        // exit-node conflicts without mutating the daemon's live prefs.
        let full = crate::prefs::Prefs {
            hostname: Some("badhostname.tailscale.".into()),
            exit_node: Some("100.64.0.2".into()),
            advertise_exit_node: true,
            ..Default::default()
        };
        let checked = dispatch(
            Request::CheckPrefs {
                exit_node: None,
                advertise_exit_node: None,
                advertise_routes: None,
                ssh: None,
                auto_update: None,
                prefs: Some(Box::new(full)),
            },
            Access::ReadWrite,
            None,
            &backend,
        )
        .await;
        match checked {
            Response::Error { message } => {
                assert!(message.contains("bad hostname [test]"), "got: {message}");
                assert!(
                    message.contains(
                        "Cannot advertise an exit node and use an exit node at the same time."
                    ),
                    "got: {message}"
                );
            }
            other => panic!("expected CheckPrefs error, got {other:?}"),
        }

        // A full `Prefs` naming an exit node the netmap does not hold is NOT resolved: Go's
        // `checkExitNodePrefsLocked` only checks the advertise conflict (`local.go:5417-5434`).
        let unresolved = crate::prefs::Prefs {
            exit_node: Some("no-such-peer".into()),
            ..Default::default()
        };
        let checked = dispatch(
            Request::CheckPrefs {
                exit_node: None,
                advertise_exit_node: None,
                advertise_routes: None,
                ssh: None,
                auto_update: None,
                prefs: Some(Box::new(unresolved)),
            },
            Access::ReadWrite,
            None,
            &backend,
        )
        .await;
        assert!(matches!(checked, Response::Ok { .. }), "{checked:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every local user may ping, so a part of the probes is kept for callers with write access.
    #[tokio::test]
    async fn pings_of_read_only_callers_leave_room_for_the_operator() {
        let (dir, backend) = fg_backend("ping-room").await;
        {
            let mut be = backend.lock().await;
            be.install_unregistered_device_for_test().await;
            be.fill_ping_probes_for_test();
        }
        for (access, refused) in [(Access::ReadOnly, true), (Access::ReadWrite, false)] {
            let ping = Request::Ping {
                ip: "100.64.0.2".into(),
                timeout_ms: Some(1_000),
                ping_type: None,
                size: 0,
            };
            // Over the socket, where the access of the caller is resolved.
            let (client, server) = UnixStream::pair().unwrap();
            // The uid is neither root's nor the daemon's: an operator has only the access.
            let task = tokio::spawn(handle_conn(
                server,
                access,
                Some(4_000_000),
                backend.clone(),
                Arc::new(ConnPool::new(0, 0)),
                Arc::new(Notify::new()),
            ));
            let mut peer = BufReader::new(client);
            let request = serde_json::to_string(&ping).unwrap() + "\n";
            peer.get_mut().write_all(request.as_bytes()).await.unwrap();
            let mut reply = String::new();
            peer.read_line(&mut reply).await.unwrap();
            assert!(reply.contains(r#""kind":"error""#), "{reply}");
            let too_many = reply.contains("too many pings");
            assert_eq!(too_many, refused, "{access:?}: {reply}");
            drop(peer);
            task.await.unwrap().unwrap();
        }
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `lock local-disable` (Go `serveTKALocalDisable`, `ipn/localapi/tailnetlock.go:237-259`): a
    /// caller without write access gets Go's `tailnet-lock modify access denied`; an authorized caller
    /// on a stopped node gets the daemon's `node is not up` rather than a silent success.
    #[tokio::test]
    async fn dispatch_lock_local_disable_is_write_gated_and_needs_the_node() {
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-lock-local-disable-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));

        let denied = dispatch(Request::LockLocalDisable, Access::ReadOnly, None, &backend).await;
        assert!(
            matches!(&denied, Response::Error { message } if message == "tailnet-lock modify access denied"),
            "{denied:?}"
        );

        let down = dispatch(Request::LockLocalDisable, Access::ReadWrite, None, &backend).await;
        assert!(
            matches!(&down, Response::Error { message } if message == "node is not up"),
            "{down:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `dns-osconfig` (Go `serveDNSOSConfig`, `ipn/localapi/localapi.go:1707-1745`): a caller without
    /// write access gets Go's `dns-osconfig dump access denied`. On the netstack data path, Go's noop
    /// DNS manager has no base config, so an authorized caller gets Go's `not supported` error, with
    /// or without the node up.
    #[tokio::test]
    async fn dispatch_dns_osconfig_is_write_gated_and_follows_gos_noop_manager() {
        let dir =
            std::env::temp_dir().join(format!("tailnetd-dns-osconfig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        assert!(
            !backend.lock().await.prefs_tun(),
            "a fresh daemon runs the netstack"
        );

        let denied = dispatch(Request::DnsOsConfig, Access::ReadOnly, None, &backend).await;
        assert!(
            matches!(&denied, Response::Error { message } if message == "dns-osconfig dump access denied"),
            "{denied:?}"
        );

        let got = dispatch(Request::DnsOsConfig, Access::ReadWrite, None, &backend).await;
        assert!(
            matches!(&got, Response::Error { message } if message == "getting OS base config is not supported"),
            "{got:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stream_watch_refreshes_when_saved_exit_node_is_cleared_while_stopped() {
        let dir =
            std::env::temp_dir().join(format!("tailnetd-watch-clear-exit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let saved = crate::prefs::Prefs {
            tun_enabled: true,
            exit_node: Some("100.64.0.9".into()),
            ..Default::default()
        };
        saved.save(&dir.join("prefs.json")).await.unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));

        let (server_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
        let (_server_read, mut server_write) = server_sock.into_split();
        let (client_read, _client_write) = client_sock.into_split();
        let mut lines = tokio::io::BufReader::new(client_read).lines();

        let watch_backend = backend.clone();
        let watch_task = tokio::spawn(async move {
            let _ = stream_watch(&mut server_write, &watch_backend).await;
        });

        // Frame 1: a stopped TUN profile with a saved exit node. Since engine v0.68.0 TUN mode
        // uses the exit node, so no health warning says it is unused.
        let first_line = tokio::time::timeout(std::time::Duration::from_secs(5), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let first: Response = serde_json::from_str(&first_line).unwrap();
        match first {
            Response::Status(s) => {
                assert!(
                    !s.health.iter().any(|w| w.contains("exit node")),
                    "expected no exit-node health warning, got {:?}",
                    s.health
                );
                assert_eq!(s.prefs.exit_node.as_deref(), Some("100.64.0.9"));
            }
            other => panic!("expected Status frame, got {other:?}"),
        }

        // Clear the saved exit node via `set --exit-node=` while the node stays stopped.
        crate::ipn::drive_set(
            &backend,
            crate::ipn::SetOptions {
                exit_node: Some(None),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // Frame 2: the open watch stream refreshes promptly without a lifecycle change.
        let second_line =
            tokio::time::timeout(std::time::Duration::from_secs(5), lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        let second: Response = serde_json::from_str(&second_line).unwrap();
        match second {
            Response::Status(s) => {
                assert_eq!(s.prefs.exit_node, None);
            }
            other => panic!("expected refreshed Status frame, got {other:?}"),
        }

        drop(lines);
        watch_task.abort();
        let _ = watch_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The connection loop, not `dispatch`, serves `debug capture PATH`: the same rule holds there.
    #[tokio::test]
    async fn cross_uid_writer_cannot_name_a_capture_path() {
        let (dir, backend) = fg_backend("capture-path-guard").await;
        let owner = auth::current_euid();
        let other_uid = if owner == 424_242 { 424_243 } else { 424_242 };
        let pcap = dir.join("cap.pcap");
        for (uid, want) in [
            (Some(other_uid), "refused"),
            (None, "refused"),
            (Some(0), "node is not up"),
            (Some(owner), "node is not up"),
        ] {
            let mut conn = fg_connect_as(&backend, uid);
            let reply = conn
                .send(&Request::DebugCapture {
                    path: pcap.to_str().unwrap().into(),
                    seconds: Some(1),
                })
                .await;
            assert!(
                matches!(&reply, Response::Error { message } if message.contains(want)),
                "{uid:?}: {reply:?}"
            );
            conn.hang_up().await;
        }
        assert!(!pcap.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A client whose answer could not be written gets no pcap bytes after it, and no wait for them.
    #[tokio::test]
    async fn a_failed_answer_ends_the_capture_stream() {
        use tokio::io::AsyncReadExt as _;
        let (dir, backend) = fg_backend("capture-no-ack").await;
        let (_control, dev) = {
            let mut be = backend.lock().await;
            let control = be.install_registering_device_for_test().await;
            (control, be.device_handle().unwrap())
        };
        // The pcap header is queued from here on.
        let tap = crate::capture::Tap::start(dev).await.unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        let (read, mut write_half) = server.into_split();
        let acked = Err(anyhow::anyhow!("the client stopped reading"));
        let ended = stream_tap(tap, acked, &mut BufReader::new(read), &mut write_half).await;
        assert_eq!(ended.unwrap_err().to_string(), "the client stopped reading");
        drop(write_half);
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty(), "{} bytes after a failed answer", got.len());
        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Ctrl-C on either form of `debug capture` ends the capture, long before its time is up, and
    /// keeps what was captured.
    #[tokio::test]
    async fn a_client_that_hangs_up_ends_its_capture() {
        let (dir, backend) = fg_backend("capture-hang-up").await;
        let _control = {
            let mut be = backend.lock().await;
            be.install_registering_device_for_test().await
        };
        let pcap = dir.join("out.pcap");

        let mut conn = fg_connect_as(&backend, Some(auth::current_euid()));
        let request = serde_json::json!({"cmd": "debug_capture", "path": pcap, "seconds": 3600});
        conn.writer
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        // The file gets the pcap header only once the tap is in place.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while std::fs::metadata(&pcap).map_or(0, |m| m.len()) < 24 {
                assert!(!conn.task.is_finished(), "the capture ended at once");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the capture must start");
        conn.hang_up().await;
        assert_eq!(std::fs::metadata(&pcap).unwrap().len(), 24);

        let mut conn = fg_connect(&backend);
        let ack = conn.send(&Request::DebugCaptureStream).await;
        assert!(matches!(ack, Response::Ok { .. }), "{ack:?}");
        conn.hang_up().await;

        backend.lock().await.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_caller_without_a_uid_is_read_only() {
        let (dir, backend) = fg_backend("no-uid").await;
        let policy = ConnAuth::Policy(auth::AuthPolicy::with_owner_euid(auth::current_euid()));
        assert_eq!(policy.resolve(None, &backend).await, Access::ReadOnly);
        for req in [
            Request::Down { reason: None },
            Request::SwitchToEmptyProfile,
        ] {
            let resolved = resolve_under_profile_hold(policy, None, &backend, &req).await;
            assert_eq!(resolved.access, Access::ReadOnly, "{req:?}");
            assert!(resolved.hold.is_none(), "{req:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn cross_uid_writer_cannot_send_a_file_the_daemon_opens() {
        // Write access is not enough: the daemon opens the path, so only root and the daemon's own
        // user may name one. Sent over a connection, because a transfer never reaches `dispatch`.
        let (dir, backend) = fg_backend("cp-uid").await;
        let owner = auth::current_euid();
        let other = if owner == 424_242 { 424_243 } else { 424_242 };
        for progress in [false, true] {
            let req = Request::FileCp {
                path: "/etc/shadow".into(),
                peer: "peer".into(),
                name: None,
                progress,
                target_only: false,
                stable_id: None,
            };
            for uid in [Some(other), None, Some(0), Some(owner)] {
                let mut conn = fg_connect_as(&backend, uid);
                let Response::Error { message } = conn.send(&req).await else {
                    panic!("{uid:?} progress={progress}: must end in an error");
                };
                conn.hang_up().await;
                if uid == Some(0) || uid == Some(owner) {
                    assert_eq!(message, "node is not up", "{uid:?} progress={progress}");
                } else {
                    assert!(message.contains("refused"), "{uid:?}: {message}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn cross_uid_writer_cannot_invoke_path_taking_verbs() {
        let dir = std::env::temp_dir().join(format!(
            "tailnetd-path-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.expect("load backend")));

        let owner = auth::current_euid();
        // Pick a uid guaranteed to differ from both root (0) and `owner`.
        let other_uid = if owner == 424_242 { 424_243 } else { 424_242 };

        let path_requests = [
            Request::FileCp {
                path: "/etc/shadow".into(),
                peer: "peer".into(),
                name: None,
                progress: false,
                target_only: true,
                stable_id: None,
            },
            Request::FileGet {
                name: "x".into(),
                dest: "/tmp/out".into(),
                delete_after: false,
            },
            Request::FileGetDir {
                dir: "/tmp".into(),
                conflict: crate::localapi::ConflictPolicy::Skip,
            },
        ];

        // Even with Access::ReadWrite (e.g. an `--operator` or macOS admin caller), a non-root
        // peer whose uid differs from the daemon's own uid must be refused BEFORE touching any path.
        for req in &path_requests {
            let resp = dispatch(req.clone(), Access::ReadWrite, Some(other_uid), &backend).await;
            match resp {
                Response::Error { message } => {
                    assert!(
                        message.contains("refused"),
                        "cross-uid {req:?} must be denied, got: {message}"
                    );
                }
                other => panic!("cross-uid {req:?} must error, got: {other:?}"),
            }
            // Missing peer credentials must also fail closed.
            let resp_none = dispatch(req.clone(), Access::ReadWrite, None, &backend).await;
            match resp_none {
                Response::Error { message } => {
                    assert!(
                        message.contains("refused"),
                        "missing peer cred {req:?} must be denied, got: {message}"
                    );
                }
                other => panic!("missing peer cred {req:?} must error, got: {other:?}"),
            }
            // Root (0) and daemon owner pass the path-caller guard (and hit "node is not up" here).
            for allowed_uid in [0, owner] {
                let resp_ok =
                    dispatch(req.clone(), Access::ReadWrite, Some(allowed_uid), &backend).await;
                match resp_ok {
                    Response::Error { message } => {
                        assert_eq!(
                            message, "node is not up",
                            "uid {allowed_uid} must pass path guard for {req:?}, got: {message}"
                        );
                    }
                    other => panic!("unexpected response for uid {allowed_uid}: {other:?}"),
                }
            }
        }

        // A serve config with a path handler needs uid 0, as in Go; write access is not enough.
        let mut web = crate::localapi::WebServerConfig::default();
        web.handlers.insert(
            "/".into(),
            crate::localapi::HttpHandler {
                path: "/etc".into(),
                ..Default::default()
            },
        );
        let mut path_cfg = crate::localapi::ServeConfig::default();
        path_cfg.web.insert("host.example.ts.net:443".into(), web);
        let set_path = Request::SetServeConfig {
            config: path_cfg,
            if_match: None,
            knows_services: true,
        };
        match dispatch(
            set_path.clone(),
            Access::ReadWrite,
            Some(other_uid),
            &backend,
        )
        .await
        {
            Response::Error { message } if cfg!(any(target_os = "linux", target_os = "macos")) => {
                assert_eq!(message, "must be root to serve a path or Unix socket");
            }
            other if cfg!(any(target_os = "linux", target_os = "macos")) => {
                panic!("a non-root path serve must be refused, got: {other:?}")
            }
            _ => {}
        }
        if let Response::Error { message } =
            dispatch(set_path, Access::ReadWrite, Some(0), &backend).await
        {
            assert_ne!(message, "must be root to serve a path or Unix socket");
        }

        // `up --tun*` picks the kernel data path, a launch setting in Go: root or the daemon's own
        // user only.
        let up_tun = |tun_name: &str| Request::Up {
            authkey: None,
            control_url: None,
            hostname: None,
            tun: Some(true),
            tun_name: Some(tun_name.into()),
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
        for uid in [Some(other_uid), None] {
            match dispatch(up_tun("eth0"), Access::ReadWrite, uid, &backend).await {
                Response::Error { message } => assert!(
                    message.starts_with("up --tun: refused"),
                    "uid {uid:?} must not pick the data path, got: {message}"
                ),
                other => panic!("uid {uid:?} must not pick the data path, got: {other:?}"),
            }
        }

        // `/dev/null` only wipes the inbox and touches no host path, so a cross-uid writer is allowed.
        let wipe = Request::FileGetDir {
            dir: "/dev/null".into(),
            conflict: crate::localapi::ConflictPolicy::Skip,
        };
        let resp_wipe = dispatch(wipe, Access::ReadWrite, Some(other_uid), &backend).await;
        match resp_wipe {
            Response::Error { message } => {
                assert_eq!(
                    message, "node is not up",
                    "/dev/null wipe must pass path guard, got: {message}"
                );
            }
            other => panic!("unexpected response for /dev/null wipe: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dispatch_ping_validates_params_before_device_check() {
        let dir = std::env::temp_dir().join(format!("tailnetd-ping-params-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));

        // Invalid size on icmp returns Go's exact error even while stopped.
        let bad_size = dispatch(
            Request::Ping {
                ip: "100.64.0.1".into(),
                timeout_ms: None,
                ping_type: Some("ICMP".into()),
                size: 64,
            },
            Access::ReadOnly,
            None,
            &backend,
        )
        .await;
        assert!(matches!(
            bad_size,
            Response::Error { message }
                if message == "'size' parameter is only supported with disco pings"
        ));

        // Valid disco ping reaches the device-absent check.
        let valid = dispatch(
            Request::Ping {
                ip: "100.64.0.1".into(),
                timeout_ms: Some(500),
                ping_type: Some("disco".into()),
                size: 0,
            },
            Access::ReadOnly,
            None,
            &backend,
        )
        .await;
        assert!(matches!(valid, Response::Error { message } if message == "node is not up"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With `suspend_when_behind` set, lag drops the lagged watcher, emits a single
    /// `suspended: true` frame (no `error`), and returns `EpochEnd::Suspended` instead of closing
    /// the watch (Go `ipn/ipnlocal/local.go:4462-4475`).
    #[tokio::test]
    async fn lag_with_suspend_when_behind_emits_suspended_and_returns_suspended() {
        let dir = std::env::temp_dir().join(format!(
            "tsd-suspend-when-behind-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (mut write_half, mut reader, peer) = probed_socket_pair();
        let (watcher_probe, watcher_unread) = DropProbe::new(&peer);
        let (tx, watcher, _dropped) = ScriptedBusWatcher::pair();
        tx.send(Err(LAG_MESSAGE.to_string())).unwrap();

        let mut feeds = QuietFeeds::new();
        let mut session = NotifySession::new(true).expect("session");
        let mut epoch_feeds = feeds.feeds();
        epoch_feeds.suspend_when_behind = true;
        let end = stream_epoch(
            watcher.with_probe(watcher_probe),
            &std::sync::Weak::new(),
            false,
            &mut write_half,
            &mut session,
            &backend,
            epoch_feeds,
        )
        .await;
        assert!(
            matches!(end, EpochEnd::Suspended),
            "suspend_when_behind lag must return EpochEnd::Suspended"
        );
        assert_eq!(
            *watcher_unread.lock().unwrap(),
            Some(0),
            "lagged watcher must be dropped before writing suspended frame"
        );
        drop(write_half);
        let line = read_notify_line_or_eof(&mut reader)
            .await
            .expect("suspended frame");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed["kind"], "notify");
        assert_eq!(parsed["suspended"], true);
        assert!(parsed.get("error").is_none(), "got: {parsed}");
        assert!(parsed.get("session_id").is_some(), "got: {parsed}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A resumed session starts over from the initial notification, session id included (Go
    /// `buildInitialNotifyLocked` sets `SessionID` on the replayed notify,
    /// `ipn/ipnlocal/local.go:4109-4110,4205`). Without the replay the client cannot match the
    /// replayed frame to its session.
    #[test]
    fn a_resumed_session_sends_its_id_again_on_the_replayed_frame() {
        let mut session = NotifySession::new(true).unwrap();
        let id = session
            .stamp(crate::localapi::NotifyView::default())
            .session_id
            .expect("first frame carries the id");
        assert_eq!(session.stamp(Default::default()).session_id, None);
        session.replay();
        assert_eq!(
            session.stamp(Default::default()).session_id,
            Some(id),
            "the replayed initial frame repeats the same id"
        );
        assert_eq!(session.stamp(Default::default()).session_id, None);

        // A session that never asked for an id has none to replay.
        let mut bare = NotifySession::new(false).unwrap();
        bare.replay();
        assert_eq!(bare.stamp(Default::default()).session_id, None);
    }

    /// `resume_ipn_bus` on a live (not suspended) session drops the watcher and replays, as Go does
    /// (`ipn/ipnlocal/local.go:4176-4210`). It also consumes the wake-up: before this, the stored
    /// `Notify` permit outlived the call and silently ended the next suspension the client had not
    /// asked to end.
    #[tokio::test]
    async fn resume_on_a_live_session_replays_and_consumes_the_wakeup() {
        let dir = std::env::temp_dir().join(format!(
            "tsd-resume-live-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (mut write_half, _reader, peer) = probed_socket_pair();
        let (watcher_probe, watcher_unread) = DropProbe::new(&peer);
        let (_tx, watcher, _dropped) = ScriptedBusWatcher::pair();

        // The resume lands before the epoch starts waiting: the permit must still be seen.
        let resume = Arc::new(tokio::sync::Notify::new());
        resume.notify_one();

        let mut feeds = QuietFeeds::new();
        let mut session = NotifySession::new(true).expect("session");
        let mut epoch_feeds = feeds.feeds();
        epoch_feeds.suspend_when_behind = true;
        epoch_feeds.resume = Some(&resume);
        let end = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream_epoch(
                watcher.with_probe(watcher_probe),
                &std::sync::Weak::new(),
                false,
                &mut write_half,
                &mut session,
                &backend,
                epoch_feeds,
            ),
        )
        .await
        .expect("a resume on a live session ends the epoch");
        assert!(matches!(end, EpochEnd::Resumed));
        assert_eq!(
            *watcher_unread.lock().unwrap(),
            Some(0),
            "the live watcher and its queue are dropped before the replay"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), resume.notified())
                .await
                .is_err(),
            "no stale permit is left to end a later suspension"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn resume_on_deviceless_watch_replays_initial_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "tsd-resume-deviceless-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (mut write_half, reader, _peer) = probed_socket_pair();
        let mut lines = tokio::io::BufReader::new(reader).lines();

        let session = NotifySession::new(true).unwrap();
        let reg_id = session.pending_id().unwrap();
        let resume_notify = {
            let mut be = backend.lock().await;
            let _ended = be.register_watch_session(reg_id.clone());
            be.register_watch_resume(reg_id)
        };

        let watch_be = Arc::clone(&backend);
        let watch_task = tokio::spawn(async move {
            stream_notify(
                &mut write_half,
                &watch_be,
                session,
                true,
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                false,
                EngineFeeds::default(),
                Some(resume_notify),
            )
            .await
        });

        let first_line = tokio::time::timeout(std::time::Duration::from_secs(2), lines.next_line())
            .await
            .expect("initial frame should arrive promptly")
            .unwrap()
            .expect("initial frame line");
        let first: crate::localapi::Response = serde_json::from_str(&first_line).unwrap();
        let session_id = match first {
            crate::localapi::Response::Notify(n) => n
                .session_id
                .expect("deviceless initial frame must carry session_id"),
            other => panic!("expected Notify, got {other:?}"),
        };

        let resp = dispatch(
            crate::localapi::Request::ResumeIpnBus {
                session: session_id.clone(),
            },
            Access::ReadOnly,
            None,
            &backend,
        )
        .await;
        assert!(
            matches!(resp, crate::localapi::Response::Ok { .. }),
            "ResumeIpnBus should succeed: {resp:?}"
        );

        let replayed_line =
            tokio::time::timeout(std::time::Duration::from_secs(2), lines.next_line())
                .await
                .expect(
                    "replayed initial frame should arrive after ResumeIpnBus on deviceless watch",
                )
                .unwrap()
                .expect("replayed frame line");
        let replayed: crate::localapi::Response = serde_json::from_str(&replayed_line).unwrap();
        match replayed {
            crate::localapi::Response::Notify(n) => assert_eq!(
                n.session_id.as_deref(),
                Some(session_id.as_str()),
                "replayed initial frame must repeat the session_id"
            ),
            other => panic!("expected Notify replay, got {other:?}"),
        }

        watch_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `stream_notify` must forward `peer_changes` and `peer_patches` to the engine's
    /// `NotifyWatchOpt` mask so the engine emits peer deltas instead of full netmap snapshots
    /// (Go `ipn/backend.go:123-178`).
    #[test]
    fn engine_watch_mask_sets_peer_delta_bits() {
        use tailscale::NotifyWatchOpt;
        assert_eq!(
            engine_watch_mask(false, false, false, false),
            NotifyWatchOpt::empty()
        );
        assert_eq!(
            engine_watch_mask(false, false, true, false),
            NotifyWatchOpt::PEER_CHANGES
        );
        assert_eq!(
            engine_watch_mask(false, false, false, true),
            NotifyWatchOpt::PEER_PATCHES
        );
        assert_eq!(
            engine_watch_mask(true, false, true, true),
            NotifyWatchOpt::INITIAL_STATE
                | NotifyWatchOpt::PEER_CHANGES
                | NotifyWatchOpt::PEER_PATCHES
        );
    }

    /// `project_notify` must pass peer additions/replacements (`peers_changed`), removals
    /// (`peers_removed`) and narrow patches (`peer_changed_patch`) through to `NotifyView`,
    /// without requiring `net_map` to be set (Go `ipn/backend.go:402-439`).
    #[test]
    fn project_notify_forwards_peer_deltas_and_patches() {
        let peer = tailscale::StatusNode {
            stable_id: ts_control::StableNodeId("nPEER_DELTA".into()),
            display_name: "delta.tail0123.ts.net".into(),
            ipv4: "100.64.0.9".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::9".parse().unwrap(),
            tailscale_ips: vec!["100.64.0.9".parse().unwrap()],
            online: Some(true),
            last_seen: None,
            allowed_routes: Vec::new(),
            is_exit_node: false,
            cur_addr: None,
            peer_relay: None,
            relay: Some("iad".into()),
            ssh_host_keys: Vec::new(),
            expired: false,
            ..crate::ipn::test_status_node()
        };

        let mut delta = tailscale::Notify::default();
        delta.peers_changed = Some(vec![peer]);
        delta.peers_removed = Some(vec![ts_control::StableNodeId("nPEER_GONE".into())]);
        let view = project_notify(delta, None).expect("peer delta frame");
        assert!(view.net_map.is_none());
        let changed = view.peers_changed.expect("peers_changed");
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].stable_id, "nPEER_DELTA");
        assert_eq!(changed[0].ipv4, "100.64.0.9");
        assert_eq!(view.peers_removed, Some(vec!["nPEER_GONE".to_string()]));

        // Narrow patch projection preserves all three tri-state cases (set, clear, unchanged).
        let ts = chrono::DateTime::parse_from_rfc3339("2026-12-21T20:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let patch_set =
            peer_patch_view_from_fields("nPEER_DELTA".into(), Some(Some(false)), Some(Some(ts)));
        assert_eq!(patch_set.stable_id, "nPEER_DELTA");
        assert_eq!(patch_set.online, Some(Some(false)));
        assert_eq!(
            patch_set.last_seen,
            Some(Some("2026-12-21T20:00:00+00:00".into()))
        );

        let patch_clear = peer_patch_view_from_fields("nPEER_DELTA".into(), None, Some(None));
        assert_eq!(patch_clear.online, None);
        assert_eq!(patch_clear.last_seen, Some(None));
    }

    /// `stream_epoch` delivers `peers_changed` and `peers_removed` frames over the Unix socket
    /// with no `net_map` field (Go `ipn/backend.go:123-142,422-439`).
    #[tokio::test]
    async fn stream_epoch_delivers_peer_change_and_removal_frames() {
        let dir = std::env::temp_dir().join(format!(
            "tsd-peer-delta-stream-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (mut write_half, mut reader, _peer) = probed_socket_pair();
        let (tx, watcher, _dropped) = ScriptedBusWatcher::pair();

        let peer = tailscale::StatusNode {
            stable_id: ts_control::StableNodeId("nPEER1".into()),
            display_name: "peer1.tail0123.ts.net".into(),
            ipv4: "100.64.0.10".parse().unwrap(),
            ipv6: std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            tailscale_ips: vec!["100.64.0.10".parse().unwrap()],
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
        let mut add_frame = tailscale::Notify::default();
        add_frame.peers_changed = Some(vec![peer]);
        tx.send(Ok(Some(add_frame))).unwrap();

        let mut remove_frame = tailscale::Notify::default();
        remove_frame.peers_removed = Some(vec![ts_control::StableNodeId("nPEER1".into())]);
        tx.send(Ok(Some(remove_frame))).unwrap();
        tx.send(Ok(None)).unwrap();

        let mut feeds = QuietFeeds::new();
        let mut session = NotifySession::new(false).expect("session");
        let end = stream_epoch(
            watcher,
            &std::sync::Weak::new(),
            false,
            &mut write_half,
            &mut session,
            &backend,
            feeds.feeds(),
        )
        .await;
        assert!(matches!(end, EpochEnd::Reattach));
        drop(write_half);

        let line1 = read_notify_line_or_eof(&mut reader).await.expect("frame 1");
        let v1: serde_json::Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(v1["kind"], "notify");
        assert!(
            v1.get("net_map").is_none(),
            "delta frame omits net_map: {v1}"
        );
        assert_eq!(v1["peers_changed"][0]["stable_id"], "nPEER1");
        assert_eq!(v1["peers_changed"][0]["ipv4"], "100.64.0.10");

        let line2 = read_notify_line_or_eof(&mut reader).await.expect("frame 2");
        let v2: serde_json::Value = serde_json::from_str(&line2).unwrap();
        assert_eq!(v2["kind"], "notify");
        assert!(
            v2.get("net_map").is_none(),
            "delta frame omits net_map: {v2}"
        );
        assert_eq!(v2["peers_removed"], serde_json::json!(["nPEER1"]));

        assert!(read_notify_line_or_eof(&mut reader).await.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The update offers are about Tailscale's own releases, so a health frame leaves them out, as
    /// `status` does, with and without actions. Every other warning stays.
    #[test]
    fn a_health_frame_leaves_out_what_status_leaves_out() {
        use tailscale::health::codes;
        let warning = |code: &str| tailscale::UnhealthyState {
            warnable_code: code.into(),
            severity: tailscale::Severity::Low,
            title: code.into(),
            text: code.into(),
            broken_since: None,
            args: Default::default(),
            depends_on: Vec::new(),
            impacts_connectivity: false,
            primary_action: None,
            etag: String::new(),
        };
        let state = tailscale::HealthState {
            warnings: [
                codes::UPDATE_AVAILABLE,
                codes::SECURITY_UPDATE_AVAILABLE,
                "no-derp-home",
            ]
            .into_iter()
            .map(|code| (code.to_string(), warning(code)))
            .collect(),
        };
        for actions in [false, true] {
            let shown = reported_health(state.clone(), actions);
            assert_eq!(
                shown.warnings.keys().collect::<Vec<_>>(),
                ["no-derp-home"],
                "actions: {actions}"
            );
        }
    }

    /// Without `NotifyHealthActions`, `PrimaryAction` is appended to `Text` and cleared; with it,
    /// `PrimaryAction` is preserved (Go `appendHealthActions`,
    /// `ipn/ipnlocal/local.go:3974-3978,4217-4237`).
    #[test]
    fn apply_health_actions_folds_primary_action_unless_opted_in() {
        let mut warnings = std::collections::BTreeMap::new();
        warnings.insert(
            "node-removed".to_string(),
            tailscale::UnhealthyState {
                warnable_code: "node-removed".into(),
                severity: tailscale::Severity::High,
                title: "Node removed".into(),
                text: "This node was removed.".into(),
                broken_since: None,
                args: Default::default(),
                depends_on: Vec::new(),
                impacts_connectivity: true,
                primary_action: Some(tailscale::UnhealthyStateAction {
                    url: "https://login.tailscale.com/admin".into(),
                    label: "Re-authenticate".into(),
                }),
                etag: String::new(),
            },
        );
        let state = tailscale::HealthState { warnings };

        let folded = apply_health_actions(state.clone(), false);
        let w = &folded.warnings["node-removed"];
        assert_eq!(w.primary_action, None);
        assert_eq!(
            w.text,
            "This node was removed. Re-authenticate: https://login.tailscale.com/admin"
        );

        let kept = apply_health_actions(state, true);
        let w = &kept.warnings["node-removed"];
        assert_eq!(w.text, "This node was removed.");
        assert_eq!(
            w.primary_action.as_ref().map(|a| a.url.as_str()),
            Some("https://login.tailscale.com/admin")
        );
    }

    /// `initial_health: true` front-loads a structured `NotifyView::health` frame immediately on
    /// subscribe and replays it after `ResumeIpnBus` (Go `NotifyInitialHealthState`,
    /// `ipn/ipnlocal/local.go:4126-4128,4199-4208`).
    #[tokio::test]
    async fn initial_health_front_loads_structured_health_state_and_replays() {
        let dir = std::env::temp_dir().join(format!(
            "tsd-watch-initial-health-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let backend = Arc::new(Mutex::new(Backend::load(&dir).await.unwrap()));
        let (mut write_half, reader, _peer) = probed_socket_pair();
        let mut lines = reader.lines();

        let session = NotifySession::new(true).unwrap();
        let sid = session.pending_id().unwrap();
        let resume_notify = {
            let mut be = backend.lock().await;
            let _ = be.register_watch_session(sid.clone());
            be.register_watch_resume(sid.clone())
        };

        let watch_be = Arc::clone(&backend);
        let watch_task = tokio::spawn(async move {
            stream_notify(
                &mut write_half,
                &watch_be,
                session,
                true,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                EngineFeeds::default(),
                Some(resume_notify),
            )
            .await
        });

        let line1 = tokio::time::timeout(std::time::Duration::from_secs(2), lines.next_line())
            .await
            .expect("initial health frame should arrive promptly")
            .unwrap()
            .expect("frame 1");
        let v1: serde_json::Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(v1["kind"], "notify");
        assert_eq!(v1["session_id"], sid);
        assert_eq!(v1["health"], serde_json::json!({ "Warnings": null }));

        let resp = dispatch(
            crate::localapi::Request::ResumeIpnBus {
                session: sid.clone(),
            },
            Access::ReadOnly,
            None,
            &backend,
        )
        .await;
        assert!(matches!(resp, crate::localapi::Response::Ok { .. }));

        let line2 = tokio::time::timeout(std::time::Duration::from_secs(2), lines.next_line())
            .await
            .expect("replayed health frame should arrive after ResumeIpnBus")
            .unwrap()
            .expect("frame 2");
        let v2: serde_json::Value = serde_json::from_str(&line2).unwrap();
        assert_eq!(v2["kind"], "notify");
        assert_eq!(v2["session_id"], sid);
        assert_eq!(v2["health"], serde_json::json!({ "Warnings": null }));

        watch_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
