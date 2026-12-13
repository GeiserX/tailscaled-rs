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
use crate::ipn::{self, Backend};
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
/// verb has to make the decision explicitly). Pure — no lock, no I/O — so every rung is unit-testable
/// without a socket, a second uid, or a policy file.
pub fn shutdown_verdict(access: Access, allowed_by_policy: bool) -> Result<(), ShutdownRefusal> {
    if auth::authorize(&Request::Shutdown, access).is_err() {
        return Err(ShutdownRefusal::AccessDenied);
    }
    if !allowed_by_policy {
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
    tracing::info!(socket = %socket_path.display(), "LocalAPI listening");

    // Build the auth policy ONCE (it captures the daemon's effective uid); reused for every peer.
    let policy = AuthPolicy::from_current_process();
    // Cap concurrent connections while reserving slots for root and the daemon owner.
    let conn_pool = ConnPool::new(MAX_CONNECTIONS, RESERVED_PRIVILEGED_CONNECTIONS);
    // A SEPARATE, smaller budget for long-lived streams (`Watch`/`Nc`) so they cannot exhaust the
    // general pool above and starve short-lived control commands. Acquired inside `handle_conn` only
    // when a connection turns into a stream.
    let stream_limit = Arc::new(Semaphore::new(MAX_STREAM_CONNECTIONS));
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
                        // Authorize once, at accept: `for_peer` reads `peer_cred()` (which needs the
                        // whole stream) before `handle_conn` splits it into halves, and returns both
                        // the access decision and the uid we log — so the logged uid can never
                        // disagree with the authorization.
                        let (access, peer_uid) = policy.for_peer(&stream);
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
                            if let Err(e) =
                                handle_conn(stream, access, peer_uid, backend, stream_limit, stop_requested).await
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
#[cfg(unix)]
async fn cleanup_bound_socket(socket_path: &Path, expected_id: Option<(u64, u64)>) {
    let Some((dev, ino)) = expected_id else {
        return;
    };
    if bound_socket_id(socket_path).await == Some((dev, ino)) {
        let _ = tokio::fs::remove_file(socket_path).await;
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_dev_ino(st: &libc::stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_is_socket(st: &libc::stat) -> bool {
    (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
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
fn parent_dir_is_trusted(st: &libc::stat, euid: u32) -> bool {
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
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = socket_path.file_name().ok_or_else(|| {
        anyhow::anyhow!("LocalAPI socket {} has no file name", socket_path.display())
    })?;
    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .with_context(|| format!("invalid socket parent path {}", parent.display()))?;
    let c_name = CString::new(file_name.as_bytes())
        .with_context(|| format!("invalid socket file name {}", socket_path.display()))?;

    // SAFETY: `c_parent` is NUL-terminated; `dir_fd` is wrapped in `OwnedFd` immediately on success.
    let dir_raw = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_raw < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("opening socket dir {}", parent.display()));
    }
    // SAFETY: `dir_raw >= 0` is a freshly opened owned file descriptor.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };
    let euid = auth::current_euid();

    let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is valid and `dir_st` is a valid out-pointer.
    if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut dir_st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("fstat socket dir {}", parent.display()));
    }

    let verify_stat = |st: &libc::stat| -> Result<()> {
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
        // SAFETY: `dir_fd` is open and `c_name` is NUL-terminated. `O_PATH | O_NOFOLLOW` opens the
        // socket inode itself without connecting or following symlinks.
        let sock_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if sock_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                anyhow::bail!(
                    "LocalAPI socket {} is a symlink; refusing to chmod it",
                    socket_path.display()
                );
            }
            return Err(err).with_context(|| {
                format!("opening LocalAPI socket inode {}", socket_path.display())
            });
        }
        // SAFETY: `sock_raw >= 0` is a freshly opened owned file descriptor.
        let sock_fd = unsafe { OwnedFd::from_raw_fd(sock_raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `sock_fd` is valid and `st` is a valid out-pointer.
        if unsafe { libc::fstat(sock_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("fstat LocalAPI socket {}", socket_path.display()));
        }
        verify_stat(&st)?;

        let proc_fd_path = CString::new(format!("/proc/self/fd/{}", sock_fd.as_raw_fd()))
            .expect("numeric fd path has no NUL");
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe { libc::chmod(proc_fd_path.as_ptr(), socket_perm as libc::mode_t) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(err).with_context(|| {
                format!(
                    "chmod {socket_perm:04o} LocalAPI socket {}",
                    socket_path.display()
                )
            });
        }
        // `/proc` unavailable: fall back to `fchmodat` only if the parent directory cannot be
        // modified by untrusted users.
        if !parent_dir_is_trusted(&dir_st, euid) {
            return skip_chmod_in_untrusted_dir(parent, socket_path, socket_perm);
        }
        #[allow(clippy::unnecessary_cast)]
        if unsafe {
            libc::fchmodat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                socket_perm as libc::mode_t,
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "chmod {socket_perm:04o} LocalAPI socket {}",
                    socket_path.display()
                )
            });
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_fd` is valid, `c_name` is NUL-terminated, `st` is a valid out-pointer.
        if unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("lstat LocalAPI socket {}", socket_path.display()));
        }
        verify_stat(&st)?;
        if !parent_dir_is_trusted(&dir_st, euid) {
            return skip_chmod_in_untrusted_dir(parent, socket_path, socket_perm);
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let flags = libc::AT_SYMLINK_NOFOLLOW;
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        let flags = 0;
        #[allow(clippy::unnecessary_cast)]
        // SAFETY: `dir_fd` is open and `c_name` is NUL-terminated.
        if unsafe {
            libc::fchmodat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                socket_perm as libc::mode_t,
                flags,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "chmod {socket_perm:04o} LocalAPI socket {}",
                    socket_path.display()
                )
            });
        }
        Ok(())
    }
}

/// Mirrors Go `safesocket/unixsocket.go:57-63`: if a freshly-created socket directory for a `0666`
/// socket had all group/other bits stripped by a restrictive umask (e.g. `0077`), open it to `0755`
/// so non-root callers can reach the socket.
#[cfg(unix)]
fn open_new_socket_dir_if_restricted(dir: &Path, socket_perm: u32) {
    use std::os::unix::fs::PermissionsExt;
    if socket_perm != 0o666 {
        return;
    }
    if let Ok(meta) = std::fs::metadata(dir)
        && (meta.permissions().mode() & 0o077) == 0
    {
        let mut perms = meta.permissions();
        perms.set_mode(0o755);
        if let Err(e) = std::fs::set_permissions(dir, perms) {
            tracing::warn!(
                path = %dir.display(),
                error = %e,
                "LocalAPI: failed to chmod newly created socket dir to 0755"
            );
        }
    }
}

async fn handle_conn(
    stream: UnixStream,
    access: Access,
    peer_uid: Option<u32>,
    backend: Arc<Mutex<Backend>>,
    stream_limit: Arc<Semaphore>,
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

async fn handle_conn_with_timeout(
    stream: UnixStream,
    access: Access,
    peer_uid: Option<u32>,
    backend: Arc<Mutex<Backend>>,
    stream_limit: Arc<Semaphore>,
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
                    }) => {
                        // Judge the SUBSCRIPTION before subscribing it to anything: Go's
                        // `serveWatchIPNBus` runs all of its refusals ahead of `WatchNotifications`,
                        // so a refused watcher never takes a resource and never emits a frame. A
                        // refusal is a request-level error like a denied `nc` — write the error line
                        // and keep the request loop alive, because this connection was never
                        // hijacked. Nothing on today's wire can trigger it (see
                        // `watch_usage_refusal`); the call sits here so that the day a mask field
                        // carrying one of Go's refusals lands, the refusal is already wired.
                        if let Some(message) = watch_usage_refusal(&Request::Watch {
                            initial_state,
                            initial_netmap,
                            prefs,
                            policy,
                            suggested_exit_node,
                            initial_status,
                        }) {
                            write_response(&mut write_half, &Response::Error { message }).await?;
                            continue;
                        }
                        // A long-lived stream: take a permit from the SEPARATE stream budget so a
                        // flood of `Watch` connections can't starve the short-lived control pool. If
                        // the stream budget is exhausted, refuse cleanly (the client can retry) rather
                        // than holding the connection — a `Watch` is best-effort observability.
                        let Ok(_stream_permit) = Arc::clone(&stream_limit).try_acquire_owned()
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
                            || initial_status;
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
                        let registration =
                            match session.as_ref().and_then(NotifySession::pending_id) {
                                Some(id) => {
                                    let ended =
                                        backend.lock().await.register_watch_session(id.clone());
                                    // Dropping the sender also starts cleanup on handler cancellation
                                    // (including JoinSet::abort_all). Run it independently so cancellation
                                    // cannot interrupt it while it waits for the backend lock or re-arms.
                                    let (done, closed) = tokio::sync::oneshot::channel::<()>();
                                    let backend = Arc::clone(&backend);
                                    let cleanup = tokio::spawn(async move {
                                        let _ = closed.await;
                                        backend.lock().await.end_watch_session(&id).await;
                                    });
                                    Some((ended, done, cleanup))
                                }
                                None => None,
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
                    Ok(Request::Nc { host, port }) => {
                        if auth::authorize(
                            &Request::Nc {
                                host: host.clone(),
                                port,
                            },
                            access,
                        )
                        .is_err()
                        {
                            tracing::warn!(peer_uid = ?peer_uid, "denied LocalAPI nc: caller lacks write permission (requires root or the same user that owns the daemon)");
                            write_response(
                                &mut write_half,
                                &Response::Error {
                                    message: auth::denied_message(&Request::Nc { host, port })
                                        .into(),
                                },
                            )
                            .await?;
                            continue;
                        }
                        // A long-lived splice: take a permit from the SEPARATE stream budget (after
                        // the auth check, so a denied nc never consumes one). If exhausted, refuse —
                        // the connection was never hijacked, so keep the request loop alive.
                        let Ok(_stream_permit) = Arc::clone(&stream_limit).try_acquire_owned()
                        else {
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
                        };
                        // `stream_nc` returns Ok(true) if it hijacked the connection (spliced to EOF),
                        // Ok(false) if it only wrote an error line (connect failed) and the loop
                        // should continue serving this peer.
                        if stream_nc(&mut reader, &mut write_half, &backend, &host, port).await? {
                            break;
                        }
                    }
                    // `debug portmap` is terminal for this connection like `Watch`: it takes over
                    // the socket and streams one log line per frame until the run ends. It is a
                    // WRITE (it asks the LAN gateway to forward traffic inward), so it is authorized
                    // here before anything is sent, exactly like `nc`.
                    Ok(req @ Request::DebugPortmap { .. }) => {
                        if auth::authorize(&req, access).is_err() {
                            tracing::warn!(peer_uid = ?peer_uid, "denied LocalAPI debug portmap: caller lacks write permission (requires root or the same user that owns the daemon)");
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
                        let Ok(_stream_permit) = Arc::clone(&stream_limit).try_acquire_owned()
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
                        if let Err(refusal) = shutdown_verdict(access, shutdown_allowed_by_policy())
                        {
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
                    Ok(req) => {
                        let response = dispatch(req, access, peer_uid, &backend).await;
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
    // Subscribe to lifecycle BEFORE the first snapshot so an up/down landing between the snapshot
    // and the subscribe is never lost. `subscribe()` starts synced to the current generation.
    let mut life = {
        let be = backend.lock().await;
        be.watch_lifecycle()
    };

    // Outer loop: one "device epoch" per iteration. Re-entered whenever the device is replaced
    // (down+up) or torn down (down) — re-deriving the current receiver each time.
    loop {
        // BRIEF LOCK: snapshot status + grab the current device receiver together, so the emitted
        // snapshot and the receiver we then watch describe the same device.
        let (report, mut dev_rx) = {
            let be = backend.lock().await;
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
            // No device this epoch: nothing transitions. Wait only for the next lifecycle change,
            // then re-derive at the top (an `up` may now have installed a device).
            None => {
                if life.changed().await.is_err() {
                    return Ok(()); // lifecycle sender dropped (daemon gone)
                }
                continue;
            }
            // A device exists: stream its transitions, but also break out on a lifecycle change so a
            // replacement device is re-derived by the outer loop.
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
/// The DAEMON-built feeds do need a manual front-load. Two get one before the first epoch: prefs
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
/// replacement device. While it is owed, the first epoch subscribes the bus widened to
/// `INITIAL_STATE | INITIAL_NETMAP`, waits for that subscription's initial frame (the point at which
/// the bus task has read the engine's cells), and only then takes the snapshot. It goes out on the
/// same frame as the requested part of that engine front-load, as the session's first frame, so it
/// carries the owed session id. The prefs, policy and exit-node-suggestion front-loads are held
/// back until after it. With no device, or when the bus subscribe fails, there is no bus to order
/// against and the snapshot goes out at once. What that order guarantees, and the one window it
/// leaves, is documented on
/// [`NotifyView::initial_status`](crate::localapi::NotifyView::initial_status).
///
/// ## A reader that falls behind is NOT told (engine gap, `docs/ENGINE_ASKS.md` #45)
///
/// Frames are written to the socket inline, so a slow client stalls `watcher.next()` and the engine's
/// 128-deep per-watcher queue fills. Go disconnects such a watcher: `sendToLocked` drains its queue,
/// sends one terminal `Notify` whose `ErrMessage` is `"IPN bus consumer fell behind; closing watch"`,
/// and closes it, so the client knows to re-subscribe. The engine's bus instead drops the frame and
/// keeps streaming, and records nothing, so this function cannot tell a gap happened. It does not
/// guess (a write timeout or a queue-depth estimate would be a facsimile). Once the engine reports
/// lag, the handling is: drop the watcher (discarding queued frames), write one
/// [`NotifyView::error`](crate::localapi::NotifyView::error) frame, return — in that order.
///
/// The daemon-built prefs, policy and exit-node-suggestion feeds are not affected: they ride
/// `tokio::sync::watch`, which coalesces to the latest value instead of dropping an entry, so a slow
/// reader loses nothing.
///
/// ## Lock discipline (the load-bearing rule)
///
/// The backend guard is held only for the brief `watch_lifecycle()` subscribe and the brief
/// `device_handle()` clone — **never** across `dev.watch_ipn_bus(mask).await` (which is async and
/// constructs the per-watcher channel) nor across `watcher.next()`/`life.changed()`. We clone the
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
) -> Result<()> {
    use tailscale::NotifyWatchOpt;

    // Translate the request's ENGINE mask bools into the engine's `NotifyWatchOpt` once (the same mask
    // is re-applied to every epoch's fresh subscription so a replacement device front-loads its
    // snapshot too). `empty()` carries no initial snapshot; each requested bit adds its front-load.
    // (`prefs` and `policy` are daemon-built, NOT engine bits, so they are handled separately below.)
    let mut mask = NotifyWatchOpt::empty();
    if initial_state {
        mask = mask | NotifyWatchOpt::INITIAL_STATE;
    }
    if initial_netmap {
        mask = mask | NotifyWatchOpt::INITIAL_NETMAP;
    }

    // Subscribe to lifecycle, prefs-change ticks and exit-node-suggestion pushes BEFORE deriving the
    // first device so a change landing between the device clone and the subscribe is never lost
    // (`subscribe()` starts synced) — the same ordering `stream_watch` relies on. Both daemon-built
    // watchers are independent of the device epoch (prefs change whether or not the node is up, and a
    // suggestion published by another connection outlives this epoch), so they live across the outer
    // loop and are selected in BOTH the device-present and device-absent arms. Prefs ticks are only
    // served when the `prefs` bit is set; suggestion pushes are served to every masked watcher,
    // because Go sends a changed suggestion to `allClients` whatever their mask.
    let (mut life, mut prefs_rx, mut suggested_rx) = {
        let be = backend.lock().await;
        (
            be.watch_lifecycle(),
            be.watch_prefs(),
            be.watch_suggested_exit_node(),
        )
    };
    // The policy registry is process-global (like Go's `rsop` store list), so its tick channel is
    // subscribed WITHOUT the backend lock — but still before the first device is derived, for the same
    // reason: a reload landing between here and the first select must not be lost.
    let mut policy_rx = Backend::watch_policy();

    // `session` is one identity per connection, minted by the caller before the first frame and kept
    // across device epochs: the session id goes out once, on whichever frame is written first.

    // `initial_status` front-load (Go `NotifyInitialStatus`): owed until the first epoch sends it,
    // then never again (Go carries it in the first `Notify` only). While it is owed, the prefs and
    // policy front-loads below wait for it, so the snapshot stays the session's first frame.
    let mut status_pending = initial_status;
    // `suggested_exit_node` front-load (Go `NotifyInitialSuggestedExitNode`): owed until the first
    // epoch settles it, then never again. Go builds its initial notify once per subscription.
    let mut suggestion_pending = suggested_exit_node;

    // `prefs` front-load: emit the current prefs (Go `NotifyInitialPrefs`) as the first frame. Done
    // once up front (daemon-built, not tied to a device epoch). A write error = client gone.
    if prefs
        && !status_pending
        && emit_prefs_frame(write_half, &mut session, backend)
            .await
            .is_err()
    {
        return Ok(());
    }
    // `policy` front-load: Go's `NotifySysPolicyChanges` explicitly makes the FIRST notify — sent
    // immediately — carry the current effective snapshot, so this is part of the bit's contract, not
    // an optimisation. Also daemon-built and epoch-independent.
    if policy && !status_pending && emit_policy_frame(write_half, &mut session).await.is_err() {
        return Ok(());
    }

    // Outer loop: one "device epoch" per iteration. Re-entered whenever the device is replaced
    // (down+up) or torn down (down) — re-deriving the current device + a fresh bus watcher each time.
    loop {
        // BRIEF LOCK: clone the live device handle out, then DROP the lock before any await. The
        // `watch_ipn_bus` subscribe (async) and the subsequent streaming MUST run off-lock.
        let dev = { backend.lock().await.device_handle() };

        let Some(dev) = dev else {
            // No bus to order an owed status snapshot against, so it goes out now. An `up` landing
            // after it still wakes `life`, which was subscribed before the snapshot was taken.
            if std::mem::take(&mut status_pending)
                && emit_status_front_loads(write_half, &mut session, backend, None, prefs, policy)
                    .await
                    .is_err()
            {
                return Ok(()); // client hung up
            }
            // No engine frame is coming, so a still-unsent session id goes out on its own now. A
            // no-op when the snapshot above already carried it.
            if flush_session_id(write_half, &mut session).await.is_err() {
                return Ok(()); // client hung up
            }
            // No device, so no netmap: Go's `suggestExitNodeLocked` fails with `ErrNoPreferredDERP`
            // and its initial notify carries no suggestion. The front-load is settled as absent.
            suggestion_pending = false;
            // No device this epoch: nothing to stream from the bus. Wait for the next lifecycle change
            // — but ALSO keep serving prefs ticks if the `prefs` bit is set (prefs can change while the
            // node is down, e.g. a `set` on a down node), so a prefs watcher isn't deaf between epochs.
            tokio::select! {
                res = life.changed() => {
                    if res.is_err() {
                        return Ok(()); // lifecycle sender dropped (daemon gone)
                    }
                    continue; // re-derive at the top (an `up` may now have installed a device)
                }
                res = prefs_rx.changed(), if prefs => {
                    if res.is_err() {
                        return Ok(()); // prefs sender dropped (daemon gone)
                    }
                    if emit_prefs_frame(write_half, &mut session, backend).await.is_err() {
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
        // While the status snapshot is owed it runs after the snapshot instead (below), so that the
        // snapshot is the session's first frame.
        if suggestion_pending && !status_pending {
            suggestion_pending = false;
            if emit_suggested_exit_node_front_load(
                write_half,
                &mut session,
                backend,
                &dev,
                &mut suggested_rx,
            )
            .await
            .is_err()
            {
                return Ok(()); // client hung up
            }
        }

        // Attach a fresh IPN-bus watcher OFF-LOCK. The mask front-loads this device's current
        // state/peer set as the first `Notify` (so a replacement device re-snapshots). On failure the
        // device is already gone/closing — fall through to wait on the next lifecycle change.
        //
        // While the status snapshot is owed, the engine is also asked for its initial state and
        // netmap. The engine always sends that frame, because the state is always set, and it sends
        // it once its bus task has read the engine's cells: every change after that point is queued
        // on this watcher. `watch_ipn_bus` returning means only that the task was spawned, so this
        // frame is the one signal that a snapshot taken now cannot lose a later transition.
        let bus_mask = if status_pending {
            mask | NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::INITIAL_NETMAP
        } else {
            mask
        };
        let mut watcher = match dev.watch_ipn_bus(bus_mask).await {
            Ok(w) => w,
            Err(e) => {
                tracing::debug!(error = %e, "watch_ipn_bus failed; awaiting lifecycle change");
                // No bus to order against: an owed snapshot does not wait for the next change.
                if std::mem::take(&mut status_pending) {
                    if emit_status_front_loads(
                        write_half,
                        &mut session,
                        backend,
                        None,
                        prefs,
                        policy,
                    )
                    .await
                    .is_err()
                    {
                        return Ok(()); // client hung up
                    }
                    if std::mem::take(&mut suggestion_pending)
                        && emit_suggested_exit_node_front_load(
                            write_half,
                            &mut session,
                            backend,
                            &dev,
                            &mut suggested_rx,
                        )
                        .await
                        .is_err()
                    {
                        return Ok(()); // client hung up
                    }
                }
                // No engine frame is coming either. A no-op when the snapshot carried the id.
                if flush_session_id(write_half, &mut session).await.is_err() {
                    return Ok(()); // client hung up
                }
                if life.changed().await.is_err() {
                    return Ok(());
                }
                continue;
            }
        };
        // Release the device Arc before parking on the selects below: holding it would keep the old
        // engine alive across a concurrent `down` (the documented `Arc::into_inner` clone-count
        // concern in `device_handle`). The watcher reads cloned `watch` receivers internally, so it
        // does not need our `Arc` to keep streaming. A `Weak` stays behind so a netmap tick can ask
        // THIS epoch's device for its self node (Go `Notify.SelfChange`) without keeping the engine
        // alive between ticks. `had_self` records whether this epoch has already given us one: the
        // engine's self-node cell is never cleared once set, so from then on the query cannot wait.
        let epoch_dev = Arc::downgrade(&dev);
        let mut had_self = false;

        if std::mem::take(&mut status_pending) {
            // Prompt by construction: the bus task pushes its initial frame into a fresh channel as
            // soon as it runs, or ends (closing the channel) if the runtime is already shutting down.
            let first = watcher.next().await;
            let bus_closed = first.is_none();
            // Forward only the parts of the engine's front-load this client asked for.
            let engine_initial = match first {
                Some(notify) => {
                    let notify = retain_requested_initial(notify, initial_state, initial_netmap);
                    let self_change = if notify.net_map.is_some() {
                        ipn::fetch_self_report(&dev, had_self).await
                    } else {
                        None
                    };
                    had_self |= self_change.is_some();
                    project_notify(notify, self_change)
                }
                None => None,
            };
            if emit_status_front_loads(
                write_half,
                &mut session,
                backend,
                engine_initial,
                prefs,
                policy,
            )
            .await
            .is_err()
            {
                return Ok(()); // client hung up
            }
            if std::mem::take(&mut suggestion_pending)
                && emit_suggested_exit_node_front_load(
                    write_half,
                    &mut session,
                    backend,
                    &dev,
                    &mut suggested_rx,
                )
                .await
                .is_err()
            {
                return Ok(()); // client hung up
            }
            if bus_closed {
                continue; // re-derive at the top, exactly as the inner loop does on a closed bus
            }
        }
        drop(dev);

        // Inner loop: stream this epoch's notifications, but also break out on a lifecycle change so a
        // replacement device is re-derived by the outer loop.
        loop {
            tokio::select! {
                next = watcher.next() => {
                    match next {
                        // The device's bus closed (runtime shut down or every source sender dropped).
                        // Re-derive at the top: either a new device exists, or we fall into the None
                        // arm and wait.
                        None => break,
                        Some(notify) => {
                            // Go re-sends the self node with every netmap update (`SelfChange`) and
                            // the engine's bus carries only peers, so a netmap tick fetches it here.
                            // The upgraded `Arc` lives only for the bounded query; a `down` racing it
                            // sees the benign extra clone `device_handle` documents. A netmap that
                            // changes only this node ticks too (engine #630, ask #46), so this arm
                            // covers it with no timer.
                            let self_change = if notify.net_map.is_none() {
                                None
                            } else if let Some(dev) = epoch_dev.upgrade() {
                                ipn::fetch_self_report(&dev, had_self).await
                            } else {
                                None
                            };
                            had_self |= self_change.is_some();
                            let Some(view) = project_notify(notify, self_change) else {
                                // An all-empty Notify never occurs (the engine's bus skips empties),
                                // but if one ever arrived there is nothing to send — skip it rather
                                // than emit a meaningless frame.
                                continue;
                            };
                            if write_notify(write_half, &mut session, view).await.is_err() {
                                return Ok(()); // client hung up
                            }
                        }
                    }
                }
                res = life.changed() => {
                    if res.is_err() {
                        return Ok(()); // lifecycle sender dropped (daemon gone)
                    }
                    // A down+up replaced the device — supersede this epoch; the outer loop re-derives
                    // the new device, re-subscribes with the mask, and re-snapshots it.
                    break;
                }
                // Prefs ticks (only armed when the `prefs` bit is set): emit a fresh prefs frame in
                // place, without disturbing this device epoch's bus stream.
                res = prefs_rx.changed(), if prefs => {
                    if res.is_err() {
                        return Ok(()); // prefs sender dropped (daemon gone)
                    }
                    if emit_prefs_frame(write_half, &mut session, backend).await.is_err() {
                        return Ok(()); // client hung up
                    }
                }
                // Policy ticks (only armed when the `policy` bit is set): emit a fresh snapshot in
                // place, without disturbing this device epoch's bus stream.
                res = policy_rx.changed(), if policy => {
                    if res.is_err() {
                        return Ok(()); // policy sender dropped (process gone)
                    }
                    if emit_policy_frame(write_half, &mut session).await.is_err() {
                        return Ok(()); // client hung up
                    }
                }
                // Exit-node-suggestion pushes, armed for every masked watcher (Go sends them to
                // `allClients`; the `suggested_exit_node` bit only asks for the front-load). The
                // channel fires only when a computed suggestion DIFFERS from the last published one,
                // so a stable answer never reaches here however often it is recomputed. An empty id
                // is a change too: it tells the watcher the suggestion went away.
                res = suggested_rx.changed() => {
                    if res.is_err() {
                        return Ok(()); // suggestion sender dropped (daemon gone)
                    }
                    let id = suggested_rx.borrow_and_update().clone();
                    if emit_suggested_exit_node_frame(write_half, &mut session, &id).await.is_err() {
                        return Ok(()); // client hung up
                    }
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
}

impl NotifySession {
    /// Mint the session for one connection. Fails only if the OS entropy source does.
    fn new(initial_state: bool) -> std::io::Result<Self> {
        let pending_id = if initial_state {
            Some(new_session_id()?)
        } else {
            None
        };
        Ok(Self { pending_id })
    }

    /// The session id, while it has yet to go out; `None` once sent or if never asked for.
    fn pending_id(&self) -> Option<String> {
        self.pending_id.clone()
    }

    /// Whether the session id has yet to go out.
    fn is_pending(&self) -> bool {
        self.pending_id.is_some()
    }

    /// Fill the identity fields on a frame about to be written. A version already on the frame is
    /// kept, as Go's `sendToLocked` only fills an empty `Version`.
    fn stamp(&mut self, mut view: crate::localapi::NotifyView) -> crate::localapi::NotifyView {
        if view.version.is_none() {
            view.version = Some(NOTIFY_VERSION.to_string());
        }
        view.session_id = self.pending_id.take();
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

/// Write one notify frame, stamped with the session's identity fields. Returns `Err` if the client
/// hung up.
async fn write_notify(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    view: crate::localapi::NotifyView,
) -> Result<()> {
    write_response(write_half, &Response::Notify(session.stamp(view))).await
}

/// If the session id has not gone out yet, send it now on a frame carrying only the identity fields.
/// Called before parking where no engine frame is coming (no device, or the bus subscribe failed), so
/// a client that reads one frame for its id — as Go's foreground `serve` does — is not left waiting
/// for an `up`. Returns `Err` if the client hung up.
async fn flush_session_id(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
) -> Result<()> {
    if !session.is_pending() {
        return Ok(());
    }
    write_notify(write_half, session, crate::localapi::NotifyView::default()).await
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
            prefs: Some(view),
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

/// The `suggested_exit_node` front-load: compute this device's suggestion, then send this client that
/// computation's answer through [`emit_suggestion_front_load`] — nothing when it was not run.
/// Returns `Err` if the client hung up.
async fn emit_suggested_exit_node_front_load(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    dev: &tailscale::Device,
    suggested_rx: &mut tokio::sync::watch::Receiver<String>,
) -> Result<()> {
    let Some(response) = Backend::front_load_suggested_exit_node(backend, dev).await else {
        return Ok(()); // not computed: Go's error arm, no field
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

/// Send the session's opening frames for a watch that set `initial_status`: the status snapshot,
/// then the prefs and policy front-loads the watch asked for.
///
/// The snapshot is taken HERE, after the caller has received `engine_initial` from the bus, never
/// before it: that is what makes a transition landing after it streamed rather than lost. It goes out
/// on the same frame as `engine_initial` (the requested part of the engine's own front-load, if any),
/// so the session's first frame carries both, and the session id when one is owed. `status()` bounds
/// its engine query, so the backend lock is held briefly, as for a one-shot `status`. Returns `Err`
/// if the client hung up.
async fn emit_status_front_loads(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    session: &mut NotifySession,
    backend: &Arc<Mutex<Backend>>,
    engine_initial: Option<crate::localapi::NotifyView>,
    prefs: bool,
    policy: bool,
) -> Result<()> {
    let report = { backend.lock().await.status().await };
    write_notify(
        write_half,
        session,
        with_initial_status(engine_initial, report),
    )
    .await?;
    if prefs {
        emit_prefs_frame(write_half, session, backend).await?;
    }
    if policy {
        emit_policy_frame(write_half, session).await?;
    }
    Ok(())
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
/// While a status snapshot is owed, `stream_notify` widens the engine mask to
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

/// Project one engine [`Notify`](tailscale::Notify) into the LocalAPI [`NotifyView`] wire shape,
/// returning `None` for the (engine-impossible) all-empty notification so the caller can skip it.
///
/// The three engine fields map straight across: `state` is run through
/// [`ipn::notify_state_from_device`] to reuse `status()`'s exact state-name + terminal-`error`
/// mapping; `net_map` reuses [`ipn::peer_report_from_status_node`] (the identical `StatusNode` →
/// [`PeerReport`](crate::localapi::PeerReport) projection `status()` uses) so the watch feed and a
/// one-shot `status` describe peers identically; `browse_to_url` is rendered with `to_string()`. The
/// engine carries the interactive-login URL in its own `browse_to_url` field (derived from
/// `NeedsLogin`), so the auth-URL component of the state mapping is intentionally dropped here — the
/// URL is sourced from `browse_to_url`, never duplicated out of `state`.
///
/// `self_change` is the self node the caller fetched for this tick (Go `Notify.SelfChange`). It is
/// attached only to a frame that carries `net_map` — Go builds `SelfChange` on the netmap-update path
/// and nowhere else — so a state or URL frame never carries a self view, whatever it was handed.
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
    let self_change = net_map.as_ref().and(self_change);

    let view = crate::localapi::NotifyView {
        // The identity fields are not engine fields either: `NotifySession::stamp` sets them on the
        // way out, so every frame gets them from one place whichever feed produced it.
        version: None,
        session_id: None,
        state,
        error,
        browse_to_url,
        net_map,
        self_change,
        // `prefs`, `policy`, `suggested_exit_node` and `initial_status` are the daemon-built fields,
        // never sourced from an engine `Notify` — `project_notify` only maps engine fields, so all
        // four are always `None` here (those feeds are emitted separately by `emit_prefs_frame`/
        // `emit_policy_frame`/`emit_suggested_exit_node_frame` and `stream_notify`'s front-load).
        prefs: None,
        policy: None,
        suggested_exit_node: None,
        initial_status: None,
    };
    // The engine never emits an all-`None` Notify, but guard the projection anyway: a frame with no
    // populated field carries nothing for a consumer to apply.
    if view.state.is_none()
        && view.error.is_none()
        && view.browse_to_url.is_none()
        && view.net_map.is_none()
    {
        return None;
    }
    Some(view)
}

/// Connect to `host:port` over the tailnet and, on success, splice the LocalAPI connection to the
/// overlay TCP stream bidirectionally (the `tnet nc` path). Returns `Ok(true)` if it hijacked the
/// connection (spliced until EOF — the caller must stop serving this peer), or `Ok(false)` if it only
/// wrote an error line because the connect could not be established (the caller keeps the request
/// loop alive).
///
/// The connect runs off the backend lock (clone the device handle, drop the lock — like the other
/// diagnostics), so a long-lived `nc` never holds the lock. After the one-line `Ok` ack, the daemon
/// copies in both directions concurrently: `reader` (which carries any bytes the client already sent
/// after the request line) → the overlay stream, and the overlay stream → `write_half`. When either
/// direction hits EOF the splice ends and the connection closes.
async fn stream_nc(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    backend: &Arc<Mutex<Backend>>,
    host: &str,
    port: u16,
) -> Result<bool> {
    // Off-lock device handle, like the other diagnostics.
    let dev = { backend.lock().await.device_handle() };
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
    let tcp = match tokio::time::timeout(NC_CONNECT_TIMEOUT, dev.connect_by_name(host, port)).await
    {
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

async fn dispatch(
    req: Request,
    access: Access,
    peer_uid: Option<u32>,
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
        Request::Status => {
            let be = backend.lock().await;
            Response::Status(be.status().await)
        }
        // `Watch` (either path — bare status-stream or masked notify-stream) is intercepted in
        // `handle_conn` (it takes over the connection to stream) and never reaches `dispatch`; this
        // arm exists only for match exhaustiveness. Treat a stray `Watch` here as a single status
        // snapshot rather than erroring, regardless of its mask.
        Request::Watch { .. } => {
            let be = backend.lock().await;
            Response::Status(be.status().await)
        }
        // `nc` is intercepted in `handle_conn` (it hijacks the connection to splice) and never reaches
        // `dispatch`; this arm exists only for match exhaustiveness.
        Request::Nc { .. } => Response::Error {
            message: "internal error: nc must be handled by the connection splicer".into(),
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
        // `lock status` (Go `tailscale lock status`, read-only). Off-lock device call.
        Request::LockStatus => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::lock_status(&dev).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `lock log` (Go `tailscale lock log`, read-only). Off-lock device call; needs the node up
        // (the AUM chain is read from the live engine's synced TKA state).
        Request::LockLog { limit } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::lock_log(&dev, limit).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `lock init` (Go `tailscale lock init`): initialize the lock with this node as sole trusted
        // key. A write (authz'd above) — a control init RPC, off-lock, needs the node up.
        Request::LockInit { secret_hex } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::lock_init(&dev, &secret_hex).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `lock sign` (Go `tailscale lock sign`): co-sign a node key into the lock. A write (authz'd
        // above), but a control RPC, not a backend-state mutation — off-lock device call like the
        // diagnostics; needs the node up (the RPC goes over the live control connection).
        Request::LockSign { node_key } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::lock_sign(&dev, &node_key).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `lock disable` (Go `tailscale lock disable`): present the disablement secret. Same shape as
        // `lock sign` — a control-RPC write, off-lock, needs the node up.
        Request::LockDisable { secret_hex } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::lock_disable(&dev, &secret_hex).await,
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
        // `netcheck` (Go `tailscale netcheck`, read-only). Off-lock device call; needs the node up
        // (the net-report measurements come from the live engine).
        Request::Netcheck => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::netcheck(&dev).await,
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
        // + persists under a brief lock, then rebuilds off-lock if a device is up; a node-down reload
        // just persists (applies on the next `up`). `reload_config` fails only when the
        // file is now malformed (running node untouched); NOT being in config mode is a refusal, not
        // a failure.
        //
        // The reply is Go's bare `ok` bool and nothing else. `LocalBackend.ReloadConfig` returns
        // `(ok bool, err error)` and the CLI — not the backend — owns the two operator-facing lines,
        // so the daemon deliberately sends no sentence of its own here: any wording invented at this
        // layer would diverge from `tailscale debug reload-config`'s output. The reconciled
        // `ReloadAction` is logged rather than returned, which is where it is actually useful (an
        // operator reading the daemon log after a reload that stopped their node).
        Request::ReloadConfig => match ipn::drive_reload_config(backend).await {
            Ok(Some(action)) => {
                tracing::info!(?action, "reload-config reconciled");
                Response::ReloadConfig { reloaded: true }
            }
            // Go's `(false, nil)`: no config in use, so nothing was reloaded and nothing failed.
            Ok(None) => {
                tracing::info!("reload-config: config mode not in use");
                Response::ReloadConfig { reloaded: false }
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
        } => {
            let result = {
                let be = backend.lock().await;
                be.check_prefs(
                    exit_node,
                    advertise_exit_node,
                    advertise_routes,
                    ssh,
                    auto_update,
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
            be.bugreport(note.as_deref(), probe.as_ref())
        }
        // `serve status` (Go GetServeConfig): read the persisted serve config under a brief lock.
        Request::GetServeConfig => {
            let cfg = { backend.lock().await.serve_config().await };
            Response::ServeConfig(cfg)
        }
        // `serve tcp|https|http` / `serve reset` (Go SetServeConfig): persist the new config and
        // re-arm the serve runtime live (both lanes — TCP-forward accept loops + engine web serve)
        // when the node is up; see `Backend::set_serve_config`.
        Request::SetServeConfig { config, if_match } => {
            let mut be = backend.lock().await;
            // Go's ETag check (`ipn/ipnlocal/serve.go:372-383`), under the same lock as the write
            // so nothing can change the config between the comparison and the store.
            if let Some(tag) = if_match
                && crate::ipn::serve::serve_config_etag(&be.serve_config().await) != tag
            {
                return Response::Error {
                    message: "etag mismatch: another client changed the serve config; please try \
                              again"
                        .to_string(),
                };
            }
            match be.set_serve_config(&config).await {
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
        // `Device::new` handshake, so holding the lock is correct and keeps the swap atomic). Does NOT
        // auto-up the target — the operator runs `up` if the new profile should connect.
        //
        // An unknown target is refused with the device untouched (Go: `No profile named %q`); making
        // one is the separate `create_profile` request below.
        Request::SwitchProfile { target } => {
            let mut be = backend.lock().await;
            switch_outcome_response(be.switch_profile(&target).await)
        }
        // `switch --new <id>` (this fork's stand-in for the interactive `tailscale login` that
        // creates a profile upstream). Its own command rather than a flag on `switch_profile` so a
        // daemon that predates it cannot silently degrade the request into a plain switch — see
        // `Request::CreateProfile`.
        Request::CreateProfile { id } => {
            let mut be = backend.lock().await;
            switch_outcome_response(be.create_profile(&id).await)
        }
        // `login`'s first step (Go `LocalClient.SwitchToEmptyProfile`): move to a new, empty profile
        // so the login and its `--nickname` do not land on the profile the node was already on.
        Request::SwitchToEmptyProfile => {
            let mut be = backend.lock().await;
            switch_outcome_response(be.switch_to_empty_profile().await)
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
        // control; that half needs an engine transport — ask #41.)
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
                    Response::Ok {
                        message: "node logged out".to_string(),
                    }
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
        Request::Ping { ip, timeout_ms } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::ping(&dev, &ip, timeout_ms).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        // `debug capture` taps the dataplane for `seconds` then writes a pcap. Off-lock (it runs for
        // multiple seconds — never hold the backend Mutex across it), like `ping`/`whois`/`file_cp`.
        Request::DebugCapture { path, seconds } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                // Default the window to 10s when the client omits it (matches the CLI default).
                Some(dev) => {
                    // Audit the GRANT of a sensitive op (installing a dataplane packet tap).
                    let secs = seconds.unwrap_or(10);
                    tracing::info!(peer_uid = ?peer_uid, path = %path, seconds = secs, "debug capture started");
                    Backend::debug_capture(&dev, &path, secs).await
                }
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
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
            advertise_connector,
            report_posture,
            reset,
            force_reauth,
            ephemeral,
            client_id,
            client_secret,
            id_token,
            audience,
        } => {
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
            let wif = ipn::WifCreds::from_wire(client_id, client_secret, id_token, audience);
            if wif.is_some() && !ipn::identity_federation_built() {
                return Response::Error {
                    message: "workload-identity flags (--client-id/--client-secret/--id-token/\
                              --audience) require a daemon built with the `identity-federation` \
                              feature; this build does not have it"
                        .to_string(),
                };
            }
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
                advertise_connector,
                report_posture,
                reset,
                force_reauth,
                ephemeral,
            };
            // Accidental-revert guard (Go `checkForAccidentalSettingReverts`): unless this is a
            // `--reset` up, refuse an `up` that would silently revert a non-default pref it didn't
            // mention. This is a PURE READ that mutates nothing — done under a brief lock BEFORE
            // `drive_up` so a tripped guard leaves the node exactly as it was (no teardown, no
            // persist). On a non-empty result we return the structured reverts and the CLI renders
            // Go's "re-mention the current value of all non-default settings / pass --reset" message.
            // `--reset` opts out of the guard by construction (the operator accepts the reverts).
            if !opts.reset {
                let reverts = { backend.lock().await.up_revert_guard(&opts) };
                if !reverts.is_empty() {
                    return Response::RevertGuard { reverts };
                }
            }
            // Control-URL change guard (Go `up`'s `can't change --login-server without
            // --force-reauth`): changing which control server a Running node talks to is a
            // re-registration, so refuse it unless `--force-reauth` (which performs that fresh
            // registration) is also set. A PURE READ under the brief lock, BEFORE `drive_up`, so a
            // tripped guard leaves the node exactly as it was (Go returns the error before applying).
            // Unaffected: a bare `up`, a change on a down node, a default-synonym swap, or `up
            // --control-url X --force-reauth`.
            if backend.lock().await.up_control_url_guard(&opts) {
                return Response::Error {
                    message: "can't change --login-server without --force-reauth".to_string(),
                };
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
        // concurrent `down` may land mid-flight; `stop_device`'s `Arc::into_inner` then observes this
        // extra clone and takes the documented benign "drop the last clone" path. That is the correct
        // trade — a `down` no longer blocks for a multi-minute transfer — not a regression.
        Request::FileCp { path, peer, name } => {
            let dev = { backend.lock().await.device_handle() };
            match dev {
                Some(dev) => Backend::file_cp(&dev, &path, &peer, name.as_deref()).await,
                None => Response::Error {
                    message: "node is not up".into(),
                },
            }
        }
        Request::FileList => {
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
fn switch_outcome_response(result: anyhow::Result<crate::ipn::SwitchOutcome>) -> Response {
    match result {
        Ok(outcome) => {
            match &outcome {
                crate::ipn::SwitchOutcome::AlreadyCurrent { id } => {
                    tracing::info!(profile = %id, "switch: already on this profile; nothing changed");
                }
                crate::ipn::SwitchOutcome::Switched { id, state } => {
                    tracing::info!(profile = %id, state = state.as_str(), "switched profile (device torn down; run `up` to connect)");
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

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

    /// While a status snapshot is owed, `stream_notify` widens the engine mask to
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
        assert!(session.is_pending());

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
        assert!(!session.is_pending());

        let second = session.stamp(crate::localapi::NotifyView::default());
        assert_eq!(second.session_id, None, "no later frame repeats the id");
        assert_eq!(second.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    }

    /// Go gates `SessionID` on `NotifyInitialState`: a watch that did not ask for it gets no id on
    /// any frame, but still gets the version on every one.
    #[test]
    fn a_watch_without_initial_state_gets_a_version_but_no_session_id() {
        let mut session = NotifySession::new(false).unwrap();
        assert!(!session.is_pending());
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
            Arc::new(Semaphore::new(0)),
            Arc::new(Notify::new()),
        ));
        let mut peer = BufReader::new(client);
        for (request, expected) in [
            (r#"{"cmd":"profile_list"}"#, "profiles access denied"),
            (r#"{"cmd":"file_list"}"#, "file access denied"),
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
        let permits = Arc::new(Semaphore::new(1));
        for (request, frames) in [
            (
                r#"{"cmd":"watch","initial_status":true,"prefs":true,"policy":true}"#,
                3,
            ),
            (r#"{"cmd":"watch"}"#, 1),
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
            for _ in 0..frames {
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
            }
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
        let (client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_conn(
            server,
            Access::ReadWrite,
            None,
            backend.clone(),
            Arc::new(Semaphore::new(8)),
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
        let Response::ServeConfig(cfg) = conn.send(&Request::GetServeConfig).await else {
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
            })
            .await;
        conn.hang_up().await;
        assert!(matches!(reply, Response::Ok { .. }), "{reply:?}");
        assert_eq!(get_cfg(&backend).await.foreground.len(), 2);
        a.hang_up().await;
        b.hang_up().await;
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
                Arc::new(Semaphore::new(8)),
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
            withheld_by_policy: false,
        };
        assert!(backend.lock().await.publish_suggested_exit_node(&pick));
        let frame = next_notify_frame(&mut reader).await;
        assert_eq!(frame.suggested_exit_node.as_deref(), Some("nodeid-a"));

        // No eligible candidate any more: Go sends `SuggestedExitNode: ""`, and so does this.
        let none = Response::ExitNodeSuggestion {
            suggestion: None,
            withheld_by_policy: false,
        };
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
            withheld_by_policy: false,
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

        // What `Backend::front_load_suggested_exit_node` does: compute, then publish.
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
        let empty = Response::ExitNodeSuggestion {
            suggestion: None,
            withheld_by_policy: false,
        };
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
        // SAFETY: umask has no preconditions; this process exists only for this test.
        unsafe { libc::umask(0) };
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

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_sets_socket_inode_permissions_like_go() {
        use std::os::unix::fs::PermissionsExt;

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
        // SAFETY: umask has no preconditions; this process exists only for this test.
        unsafe { libc::umask(0o077) };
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
        let stream_limit = Arc::new(Semaphore::new(MAX_STREAM_CONNECTIONS));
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
            assert_eq!(
                shutdown_verdict(Access::ReadOnly, allowed_by_policy),
                Err(ShutdownRefusal::AccessDenied),
                "a read-only caller must get the access refusal with policy={allowed_by_policy}"
            );
        }
    }

    /// The second rung: write access is necessary and NOT sufficient. A caller that may issue
    /// `up`/`down` still cannot stop the daemon unless the administrator opted in — which is the
    /// whole shape of the key, an auditable power handed out on purpose rather than one that comes
    /// free with write access.
    #[test]
    fn a_writer_is_refused_until_the_policy_allows_it() {
        assert_eq!(
            shutdown_verdict(Access::ReadWrite, false),
            Err(ShutdownRefusal::DeniedByPolicy),
            "write access alone must NOT be enough to stop the daemon"
        );
        assert_eq!(
            shutdown_verdict(Access::ReadWrite, true),
            Ok(()),
            "write access AND the policy must together permit the shutdown"
        );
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
            shutdown_verdict(Access::ReadWrite, shutdown_allowed_by_policy()),
            Err(ShutdownRefusal::DeniedByPolicy),
            "an unconfigured daemon must refuse `shutdown` even from its owner"
        );
    }
}
