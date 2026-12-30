//! Integration tests for the daemon<->CLI LocalAPI loop (tsd-2a9).
//!
//! These exercise the *real* `server::serve` Unix-domain-socket IPC against a real
//! [`tailscaled_rs::ipn::Backend`], with a raw `tokio::net::UnixStream` playing the role of the
//! `tnet` CLI. We deliberately never join a tailnet: no network, no auth key, no `up`. The node
//! sits in `NoState`/`Stopped`, which is exactly the regime we want to pin down — the IPC contract
//! and the unauthenticated read path, not connectivity.
//!
//! Why this is safe to run in CI (`cargo test --all-targets`):
//! - `Backend::load` only reads `prefs.json` (missing → defaults), no engine, no network.
//! - `Backend::status` short-circuits when no engine is present (`device == None`), so it returns
//!   a derived `NoState`/`Stopped` snapshot without touching the engine.
//! - `Backend::down` is a no-op teardown when no engine is present, then persists prefs.
//! - No root, no tailnet, no `TS_AUTH_KEY` required; everything is local file + Unix socket.
//!
//! Each test gets a UNIQUE state dir + socket (cargo runs tests in parallel within one process),
//! and best-effort-cleans them up at the end.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tailscaled_rs::ipn::Backend;
use tailscaled_rs::localapi::{ExitNodeSuggestionView, Request, Response};
use tailscaled_rs::server;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, oneshot};

/// Per-process-unique counter so parallel tests never collide on a temp path, even within the same
/// PID (cargo runs `#[tokio::test]`s as threads in one process).
static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// A unique temp state directory for one test (`/tmp/tailnetd-it-<pid>-<n>`).
fn unique_state_dir() -> PathBuf {
    let n = UNIQUE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("tailnetd-it-{}-{}", std::process::id(), n))
}

/// A running LocalAPI server plus the handles to drive and tear it down.
struct Harness {
    state_dir: PathBuf,
    socket_path: PathBuf,
    /// The shared backend the `serve` task runs on. Retained so a test can drive backend-level
    /// lifecycle transitions (e.g. a generation bump via the public API) and observe how the live
    /// `stream_watch` server code reacts over the socket — used by the watch wake-edge regression.
    backend: Arc<Mutex<Backend>>,
    /// Fire to ask `serve` to stop.
    shutdown_tx: oneshot::Sender<()>,
    /// The spawned `serve` task; await (with a timeout) to confirm clean exit.
    serve_task: tokio::task::JoinHandle<()>,
}

impl Harness {
    /// Build a fresh state dir, load an offline `Backend`, and spawn `server::serve` on a unique
    /// socket inside that dir. Returns once the socket is connectable.
    async fn start() -> Harness {
        let state_dir = unique_state_dir();
        // Start from a clean slate so a leftover prefs.json from a crashed prior run can't taint us.
        let _ = tokio::fs::remove_dir_all(&state_dir).await;
        tokio::fs::create_dir_all(&state_dir)
            .await
            .expect("create temp state dir");

        let socket_path = state_dir.join("tailnetd.sock");

        // Offline construction: this must NOT require the engine or any network.
        let backend = Backend::load(&state_dir)
            .await
            .expect("Backend::load must succeed offline (file read only)");
        let backend = Arc::new(Mutex::new(backend));

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let serve_socket = socket_path.clone();
        let serve_backend = Arc::clone(&backend);
        let serve_task = tokio::spawn(async move {
            server::serve(&serve_socket, serve_backend, async {
                // Resolve when the test fires `shutdown_tx`, or immediately if it's dropped.
                shutdown_rx.await.ok();
            })
            .await
            .expect("serve returned an error");
        });

        wait_for_socket(&socket_path).await;

        Harness {
            state_dir,
            socket_path,
            backend,
            shutdown_tx,
            serve_task,
        }
    }

    /// Send one request line and read exactly one response line over a fresh connection.
    ///
    /// We use one connection per round-trip on purpose: the MVP transport is newline-delimited and
    /// the connection is long-lived, but a fresh connection per call keeps each assertion isolated
    /// and matches how the thin CLI behaves (connect, one command, done).
    async fn round_trip(&self, request_line: &str) -> Response {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .expect("CLI connect to LocalAPI socket");
        let (read_half, mut write_half) = stream.into_split();

        let mut line = request_line.to_string();
        if !line.ends_with('\n') {
            line.push('\n');
        }
        write_half
            .write_all(line.as_bytes())
            .await
            .expect("write request");
        write_half.flush().await.expect("flush request");

        let mut reader = BufReader::new(read_half);
        let mut response_line = String::new();
        let n = reader
            .read_line(&mut response_line)
            .await
            .expect("read response line");
        assert!(n > 0, "server closed without replying to: {request_line}");

        serde_json::from_str::<Response>(response_line.trim_end()).unwrap_or_else(|e| {
            panic!("response was not valid Response JSON ({e}): {response_line:?}")
        })
    }

    /// Open a long-lived `Watch` stream over a fresh connection and read the FIRST snapshot.
    ///
    /// Unlike [`round_trip`](Harness::round_trip), `Watch` is terminal for the connection: the daemon
    /// hands the socket to `stream_watch`, which streams a `Response::Status` line per device epoch /
    /// lifecycle change. Returns the still-open write half (held by the caller so the connection stays
    /// open for the lifetime of the watch), the still-open reader (to read further snapshots as the
    /// backend transitions), and the first decoded snapshot. `stream_watch` emits the first snapshot
    /// unconditionally before it ever parks on a `changed()`, so this initial read returns promptly.
    async fn open_watch_stream(
        &self,
    ) -> (
        tokio::net::unix::OwnedWriteHalf,
        BufReader<tokio::net::unix::OwnedReadHalf>,
        Response,
    ) {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .expect("CLI connect to LocalAPI socket for watch");
        let (read_half, mut write_half) = stream.into_split();
        write_half
            .write_all(b"{\"cmd\":\"watch\"}\n")
            .await
            .expect("write watch request");
        write_half.flush().await.expect("flush watch request");

        let mut reader = BufReader::new(read_half);
        let first = read_watch_status(&mut reader).await;
        (write_half, reader, first)
    }

    /// Fire shutdown, await the serve task with a timeout (a hang fails the test instead of
    /// blocking forever), assert the socket file was removed, and best-effort-clean the state dir.
    async fn shutdown_and_verify(self) {
        let Harness {
            state_dir,
            socket_path,
            backend: _,
            shutdown_tx,
            serve_task,
        } = self;

        // Ask serve to stop. If the receiver were already gone this returns Err, which is fine.
        let _ = shutdown_tx.send(());

        match tokio::time::timeout(Duration::from_secs(5), serve_task).await {
            Ok(join_result) => join_result.expect("serve task panicked"),
            Err(_) => panic!("serve task did not exit within 5s after shutdown signal"),
        }

        // `serve` removes the socket on clean exit.
        assert!(
            !socket_path.exists(),
            "socket file should be removed after shutdown: {}",
            socket_path.display()
        );

        let _ = tokio::fs::remove_dir_all(&state_dir).await;
    }
}

/// Poll until the daemon has bound and the socket is connectable, or fail after a bounded wait.
async fn wait_for_socket(socket_path: &std::path::Path) {
    for _ in 0..200 {
        if UnixStream::connect(socket_path).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "LocalAPI socket never became connectable: {}",
        socket_path.display()
    );
}

/// Read exactly one `Response::Status` line from an open `Watch` stream, asserting it is a status
/// (the only thing `stream_watch` ever emits). Used for the first snapshot, which always arrives
/// promptly; for the "did a NEW snapshot arrive?" assertion use [`try_read_watch_status`] instead.
async fn read_watch_status(reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>) -> Response {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .expect("read watch status line");
    assert!(n > 0, "watch stream closed unexpectedly");
    serde_json::from_str::<Response>(line.trim_end())
        .unwrap_or_else(|e| panic!("watch line was not valid Response JSON ({e}): {line:?}"))
}

/// Try to read one more snapshot from an open `Watch` stream within `dur`. Returns `Some(Response)`
/// if a fresh line arrived, `None` if it timed out. This is the crux of the lost-wakeup regression:
/// a BOUNDED read so the test FAILS (returns `None` → assertion fires) rather than HANGS forever if
/// the wake edge is missing and no second snapshot is ever emitted.
async fn try_read_watch_status(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    dur: Duration,
) -> Option<Response> {
    let mut line = String::new();
    match tokio::time::timeout(dur, reader.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => Some(
            serde_json::from_str::<Response>(line.trim_end()).unwrap_or_else(|e| {
                panic!("watch line was not valid Response JSON ({e}): {line:?}")
            }),
        ),
        // EOF (n == 0) or a read error: the stream ended — treat as "no new snapshot".
        Ok(_) => None,
        // Timed out: no new snapshot arrived within the window (the lost-wakeup symptom).
        Err(_) => None,
    }
}

/// `initial_status` (Go `NotifyInitialStatus`) edges that
/// `an_initial_status_watch_front_loads_the_status_report_once` does not cover: a watch that did not
/// set the bit never receives a snapshot, and when the session id rides the snapshot it is not
/// repeated on the prefs frame that follows (Go puts `SessionID` on the same first Notify that carries
/// `InitialStatus`).
#[tokio::test]
async fn initial_status_is_only_sent_when_asked_for_and_carries_the_id_once() {
    let harness = Harness::start().await;

    // Without the bit: the same front-loads, and no snapshot anywhere.
    let (_write, mut reader) = open_masked_watch(
        &harness,
        b"{\"cmd\":\"watch\",\"prefs\":true,\"policy\":true}\n",
    )
    .await;
    let view = read_notify(&mut reader, "the prefs and policy front-loads").await;
    assert!(view.prefs.is_some() && view.policy.is_some(), "{view:?}");
    assert!(
        view.initial_status.is_none(),
        "a watch that did not ask for the snapshot must not get one, got {view:?}"
    );

    // With `initial_state` as well, the one first frame has the session id, the snapshot and the
    // prefs, and nothing repeats them.
    let (_write, mut reader) = open_masked_watch(
        &harness,
        b"{\"cmd\":\"watch\",\"initial_state\":true,\"prefs\":true,\"initial_status\":true}\n",
    )
    .await;
    let first = read_notify(&mut reader, "the first frame").await;
    assert!(
        first.initial_status.is_some() && first.session_id.is_some() && first.prefs.is_some(),
        "the first frame has all that the watch asked for: {first:?}"
    );
    let next = try_read_watch_status(&mut reader, Duration::from_millis(300)).await;
    assert!(next.is_none(), "nothing is sent twice: {next:?}");

    harness.shutdown_and_verify().await;
}

/// 1. status round-trip: a fresh, never-configured node reports an unauthenticated, not-running
///    snapshot, and the server shuts down cleanly (socket removed).
#[tokio::test]
async fn status_round_trip_reports_offline_state() {
    let harness = Harness::start().await;

    let resp = harness.round_trip(r#"{"cmd":"status"}"#).await;
    match resp {
        Response::Status(report) => {
            // A node that has never been `up`'d and isn't logged out derives to NoState; once it
            // has been configured (or after a `down`) it derives to Stopped. Accept either of the
            // two offline states — both are correct "we have no engine" outcomes.
            assert!(
                report.state == "NoState" || report.state == "Stopped",
                "fresh offline node should be NoState or Stopped, got {:?}",
                report.state
            );
            assert!(
                !report.want_running,
                "a node that was never brought up must not want to be running"
            );
            // No engine → no self address and no peers.
            assert!(
                report.self_ipv4.is_none(),
                "offline node has no tailnet IPv4"
            );
            assert!(report.peers.is_empty(), "offline node has no peers");
        }
        other => panic!("expected Response::Status, got {other:?}"),
    }

    harness.shutdown_and_verify().await;
}

/// 2. down round-trip: `down` succeeds offline (no engine to tear down, just persists intent), and
///    a subsequent `status` reports `want_running=false`. Because this harness *never registers*
///    (no auth key, no `up` — see the module docs), no node key was ever minted, so the derived
///    state is **`NoState`**, NOT `Stopped`: Go's `nextStateLocked` gates the no-netmap `Stopped`
///    return on `hasNodeKeyLocked()` (`ipn/ipnlocal/local.go`: `!wantRunning && !loggedOut &&
///    !blocked && hasNodeKey → Stopped`, else the `netMap==nil`/`state==NoState` path → `NoState`).
///    A never-registered node down is `NoState` in Go too. (The `has_node_key → Stopped` path — the
///    real up→down→restart case — is pinned by the `down_with_persisted_key_is_stopped` unit test.)
#[tokio::test]
async fn down_round_trip_then_status_is_no_state() {
    let harness = Harness::start().await;

    let down_resp = harness.round_trip(r#"{"cmd":"down"}"#).await;
    match down_resp {
        Response::Ok { message } => {
            assert!(!message.is_empty(), "Ok response should carry a message");
        }
        other => panic!("expected Response::Ok from down, got {other:?}"),
    }

    // After `down` on a never-registered node, want_running is false and — with no persisted node
    // key — the derived state is NoState (matching Go's hasNodeKeyLocked() gate), not Stopped.
    let status_resp = harness.round_trip(r#"{"cmd":"status"}"#).await;
    match status_resp {
        Response::Status(report) => {
            assert!(
                !report.want_running,
                "after down, want_running must be false"
            );
            assert_eq!(
                report.state, "NoState",
                "a never-registered node (no node key) derives to NoState after down, like Go"
            );
        }
        other => panic!("expected Response::Status after down, got {other:?}"),
    }

    harness.shutdown_and_verify().await;
}

/// `reload-config` end to end over the real socket: the daemon answers with Go's bare `ok` bool, and
/// the CLI turns that bool into the exact bytes `tailscale debug reload-config` writes.
///
/// Go splits this verb in two. `LocalBackend.ReloadConfig` returns `(ok bool, err error)` — `(true,
/// nil)` when a config was re-read, `(false, nil)` when the daemon holds no config at all — and
/// `cmd/tailscale/cli/debug.go`'s `reloadConfig` turns that bool into the only two lines an operator
/// ever sees: `config reloaded` on ok, or `config mode not in use` followed by `os.Exit(1)`. Both go
/// to STDOUT via `printf`, so neither carries an `error:` prefix. Keeping the split means the daemon
/// must NOT author a sentence of its own: a message on this path is wording Go does not have, so a
/// script grepping Go's output against this daemon would find nothing.
///
/// This drives the whole production path — the built `tnet` binary → the socket → dispatch →
/// `ipn::drive_reload_config` → `Backend::reload_config` → the reply → the printed line and the
/// process exit code — for both bool arms:
///
/// * `reloaded: false` — no `--config` in use. It must be this NON-error reply, not
///   `Response::Error`: Go's `(false, nil)` is a refusal, and the CLI (not the daemon) decides it
///   means "print a line and exit 1".
/// * `reloaded: true` — a config file was re-read and adopted. Which reconcile ran (here
///   `PersistedOnly`, the one arm reachable with no engine; `Rebuild`/`BringDown` need a real
///   tailnet, i.e. the gated e2e) stays daemon-side in the log, exactly as it does upstream.
///
/// The stdout/exit-code halves are the ones that would catch a regression in the CLI arm: swapping
/// the two lines, or dropping the `exit(1)`, changes nothing a wire-level assertion can see.
#[tokio::test]
async fn reload_config_speaks_gos_exact_lines_and_exit_codes_over_the_wire() {
    let harness = Harness::start().await;

    /// Run the built `tnet reload-config` against this daemon's socket and hand back its output.
    async fn run_tnet_reload_config(socket: &std::path::Path) -> std::process::Output {
        let socket = socket.to_path_buf();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_tnet"))
                .arg("--socket")
                .arg(&socket)
                .arg("reload-config")
                .output()
                .expect("the `tnet` binary built for this test should run")
        })
        .await
        .expect("tnet subprocess join")
    }

    // (1) No `--config` in use → `ok: false`, and NOT an error. (The harness's Backend::load records
    // no config path, exactly like a `tailnetd` started without the flag.)
    match harness.round_trip(r#"{"cmd":"reload_config"}"#).await {
        Response::ReloadConfig { reloaded, .. } => assert!(
            !reloaded,
            "not being in config mode must report ok=false (Go's (false, nil))"
        ),
        other => panic!(
            "not being in config mode is Go's (false, nil) refusal, so the daemon must still reply \
             ReloadConfig{{reloaded: false}}, got {other:?}"
        ),
    }

    // ...and the bytes an operator (or their script) actually sees for that bool: Go's refusal line
    // on stdout, nothing on stderr, exit 1.
    let out = run_tnet_reload_config(&harness.socket_path).await;
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "config mode not in use\n",
        "Go prints exactly this on the not-in-config-mode arm, via printf on stdout"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "",
        "the refusal is not an error — Go uses printf, not errf, so stderr stays empty"
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "Go's reloadConfig calls os.Exit(1) after printing the refusal"
    );

    // (2) Point the daemon at a config file (as `tailnetd`'s main() does for `--config`) and reload
    // it. The node is down (this harness never joins a tailnet), so the reconcile is PersistedOnly —
    // which the operator-facing reply deliberately does not mention.
    let cfg_path = harness.state_dir.join("daemon-config.json");
    tokio::fs::write(
        &cfg_path,
        br#"{"version":"alpha0","Hostname":"reloaded-over-the-wire"}"#,
    )
    .await
    .expect("write daemon config");
    harness
        .backend
        .lock()
        .await
        .set_config_source(tailscaled_rs::conffile::ConfigSource::File(cfg_path));

    match harness.round_trip(r#"{"cmd":"reload_config"}"#).await {
        Response::ReloadConfig { reloaded, .. } => assert!(
            reloaded,
            "a config that was re-read and adopted must report ok=true"
        ),
        other => panic!("expected Response::ReloadConfig from reload_config, got {other:?}"),
    }

    // ...and the success bytes: Go's one line on stdout, exit 0.
    let out = run_tnet_reload_config(&harness.socket_path).await;
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "config reloaded\n",
        "Go prints exactly this on ok — not a reworded 'configuration reloaded…' variant"
    );
    assert!(
        out.status.success(),
        "a successful reload exits 0; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The reloaded config really was adopted (so ok=true is not describing a no-op).
    let status = harness.round_trip(r#"{"cmd":"status"}"#).await;
    match status {
        Response::Status(report) => assert_eq!(
            report.prefs.hostname.as_deref(),
            Some("reloaded-over-the-wire"),
            "the reloaded Hostname must be visible in status"
        ),
        other => panic!("expected Response::Status, got {other:?}"),
    }

    harness.shutdown_and_verify().await;
}

/// 2b. The owner may read and write over the real listener. Check the same requests
/// against the read-only policy here. The server test
/// `read_only_peer_receives_endpoint_refusals_over_the_socket` exercises the actual
/// read-only responses by passing that access level to `handle_conn` on a socket pair.
#[tokio::test]
async fn auth_gate_denies_write_allows_read() {
    use tailscaled_rs::auth::{Access, authorize};

    // --- Allow-side, over the real socket (owner peer → ReadWrite). ---
    let harness = Harness::start().await;

    // A WRITE command from the owner must NOT be permission-denied. (Offline `down` returns Ok; the
    // point here is the gate did not reject it — so assert it is specifically NOT the deny Error.)
    let down_resp = harness.round_trip(r#"{"cmd":"down"}"#).await;
    if let Response::Error { ref message } = down_resp {
        assert!(
            message != tailscaled_rs::auth::denied_message(&Request::Down { reason: None }),
            "owner peer must NOT be denied a write over the socket, got: {message}"
        );
    }
    assert!(
        matches!(down_resp, Response::Ok { .. }),
        "owner `down` should succeed offline (write allowed by the gate), got {down_resp:?}"
    );

    // A READ command from the owner still succeeds.
    let status_resp = harness.round_trip(r#"{"cmd":"status"}"#).await;
    assert!(
        matches!(status_resp, Response::Status(_)),
        "owner `status` (read) must succeed, got {status_resp:?}"
    );

    harness.shutdown_and_verify().await;

    // --- Deny-side, through the exact predicate `dispatch` calls before taking the backend lock. ---
    // A ReadOnly caller: the write verb is denied, the read verb is allowed. These are the real
    // `Request` values the daemon dispatches on (not stand-ins).
    let write_req = Request::Down { reason: None };
    let read_req = Request::status();
    assert_eq!(
        authorize(&write_req, Access::ReadOnly),
        Err(tailscaled_rs::auth::Denied),
        "a ReadOnly peer MUST be denied a write command (`down`) — the gate dispatch runs"
    );
    assert_eq!(
        authorize(&read_req, Access::ReadOnly),
        Ok(()),
        "a ReadOnly peer MUST still be allowed a read command (`status`)"
    );
}

/// 3. bad request: a malformed command yields a `Response::Error` and does NOT crash the
///    connection or the serve loop (a follow-up `status` on a new connection still works).
#[tokio::test]
async fn bad_request_yields_error_and_keeps_serving() {
    let harness = Harness::start().await;

    let resp = harness.round_trip(r#"{"cmd":"frobnicate"}"#).await;
    match resp {
        Response::Error { message } => {
            assert!(!message.is_empty(), "Error response should explain why");
        }
        other => panic!("expected Response::Error for unknown command, got {other:?}"),
    }

    // The loop must survive a bad request: a fresh, well-formed status still gets served.
    let follow_up = harness.round_trip(r#"{"cmd":"status"}"#).await;
    assert!(
        matches!(follow_up, Response::Status(_)),
        "server must keep serving after a bad request, got {follow_up:?}"
    );

    harness.shutdown_and_verify().await;
}

/// 3b. `debug capture` on an offline node (no device) yields "node is not up" — it never creates the
///     pcap file (the device-absent branch is reached before any file open). Confirms the write-gated
///     diagnostic degrades cleanly on a down node, like `ping`/`whois`.
#[tokio::test]
async fn debug_capture_on_offline_node_is_node_not_up() {
    let harness = Harness::start().await;

    let path = std::env::temp_dir().join(format!("tnet-capture-test-{}.pcap", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let req = format!(
        r#"{{"cmd":"debug_capture","path":{:?},"seconds":1}}"#,
        path.to_string_lossy()
    );
    let resp = harness.round_trip(&req).await;
    match resp {
        Response::Error { message } => {
            assert!(
                message.contains("not up"),
                "offline capture should say the node is not up, got: {message}"
            );
        }
        other => panic!("expected Response::Error for offline capture, got {other:?}"),
    }
    // The streaming form refuses with the same line and takes nothing over.
    match harness
        .round_trip(r#"{"cmd":"debug_capture_stream"}"#)
        .await
    {
        Response::Error { message } => assert_eq!(message, "node is not up"),
        other => panic!("expected Response::Error for an offline capture stream, got {other:?}"),
    }
    // The device-absent branch must not have created the file.
    assert!(
        !path.exists(),
        "no pcap file should be created when the node is down"
    );

    harness.shutdown_and_verify().await;
}

/// The Taildrop + config wire requests added this session (`file get <dir>`, `file cp [--name]`,
/// `file cp --targets`) must each reach their server-dispatch arm and, on an OFFLINE node (no engine
/// device), return a clean "node is not up" error rather than panicking, hanging, or mis-routing.
/// These verbs all need a live `Device`, so the device-absent branch is the right offline outcome —
/// this proves the dispatch arm EXISTS and is reachable over the real socket (the unit tests cover
/// only serde + pure helpers, not end-to-end dispatch). Mirrors `debug_capture_on_offline_node_...`.
#[tokio::test]
async fn new_taildrop_wire_requests_dispatch_and_report_node_not_up_offline() {
    let harness = Harness::start().await;

    let dir = std::env::temp_dir().join(format!("tnet-getdir-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);

    // Each is a real CLI-emitted request line; all should hit the device-absent branch on a fresh
    // (never-up) node and reply `node is not up`. Build via the typed `Request` so the wire `cmd`
    // tags are exactly what the CLI emits (no hand-typed JSON to drift).
    let cases: Vec<(&str, Request)> = vec![
        (
            "file get <dir> (FileGetDir, write)",
            Request::FileGetDir {
                dir: dir.to_string_lossy().into_owned(),
                conflict: tailscaled_rs::localapi::ConflictPolicy::Skip,
            },
        ),
        (
            "file cp with --name (FileCp{name}, write)",
            Request::FileCp {
                path: "/tmp/whatever.bin".to_string(),
                peer: "100.64.0.2".to_string(),
                name: Some("renamed.bin".to_string()),
                progress: false,
                target_only: false,
                stable_id: None,
            },
        ),
        (
            // The progress form takes its own connection-loop arm; it must keep the same gates
            // and answer an offline node with the same one line.
            "file cp with progress (FileCp{progress}, write)",
            Request::FileCp {
                path: "/tmp/whatever.bin".to_string(),
                peer: "100.64.0.2".to_string(),
                name: None,
                progress: true,
                target_only: false,
                stable_id: None,
            },
        ),
        (
            // The stdin target check goes through the same write gate and engine check.
            "file cp target check (FileCp{target_only}, write)",
            Request::FileCp {
                path: String::new(),
                peer: "100.64.0.2".to_string(),
                name: None,
                progress: false,
                target_only: true,
                stable_id: None,
            },
        ),
        (
            "file cp --targets (FileTargets, read)",
            Request::FileTargets,
        ),
    ];

    for (label, req) in cases {
        let line = serde_json::to_string(&req).expect("serialize request");
        match harness.round_trip(&line).await {
            Response::Error { message } => assert!(
                message.contains("not up"),
                "{label}: offline node should report 'not up', got: {message}"
            ),
            other => panic!("{label}: expected Response::Error on an offline node, got {other:?}"),
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
    harness.shutdown_and_verify().await;
}

/// 4. wire-format guard: assert the exact on-the-wire bytes of the request/response discriminants
///    at the integration boundary. This mirrors the unit tests in `localapi.rs` but guards against
///    wire drift from the consumer's side (the bytes the daemon and CLI must agree on).
#[tokio::test]
async fn wire_format_discriminants_are_stable() {
    // Requests the CLI emits.
    assert_eq!(
        serde_json::to_string(&Request::status()).expect("serialize Status"),
        r#"{"cmd":"status"}"#,
        "status request wire format drifted"
    );
    assert_eq!(
        serde_json::to_string(&Request::Down { reason: None }).expect("serialize Down"),
        r#"{"cmd":"down"}"#,
        "down request wire format drifted"
    );

    // The error reply the daemon emits must be tagged `kind:"error"`.
    let err = Response::Error {
        message: "boom".to_string(),
    };
    assert_eq!(
        serde_json::to_string(&err).expect("serialize Error"),
        r#"{"kind":"error","message":"boom"}"#,
        "error response wire format drifted"
    );

    // And the bytes round-trip back into the same variant the daemon would dispatch on.
    let parsed: Request =
        serde_json::from_str(r#"{"cmd":"status"}"#).expect("parse status request");
    assert!(matches!(parsed, Request::Status { peers: true }));
    let parsed: Request = serde_json::from_str(r#"{"cmd":"down"}"#).expect("parse down request");
    assert!(matches!(parsed, Request::Down { .. }));

    // The Taildrop verbs added this session — pin their `cmd` tags so a rename can't silently break
    // the CLI↔daemon contract. `file_targets` (read) is a unit variant; `file_get_dir` carries
    // `dir`+`conflict`; `file_cp` now carries an optional `name` (serde-default → absent when None).
    assert_eq!(
        serde_json::to_string(&Request::FileTargets).expect("serialize FileTargets"),
        r#"{"cmd":"file_targets"}"#,
        "file_targets request wire format drifted"
    );
    assert_eq!(
        serde_json::to_string(&Request::FileCp {
            path: "/p".into(),
            peer: "peer".into(),
            name: None,
            progress: false,
            target_only: false,
            stable_id: None,
        })
        .expect("serialize FileCp"),
        r#"{"cmd":"file_cp","path":"/p","peer":"peer","name":null}"#,
        "file_cp request wire format drifted"
    );
    // Asking for progress adds one key; leaving it out keeps the line above byte for byte, so an
    // older daemon reads a new CLI's plain request unchanged.
    assert_eq!(
        serde_json::to_string(&Request::FileCp {
            path: "/p".into(),
            peer: "peer".into(),
            name: None,
            progress: true,
            target_only: false,
            stable_id: None,
        })
        .expect("serialize FileCp with progress"),
        r#"{"cmd":"file_cp","path":"/p","peer":"peer","name":null,"progress":true}"#,
        "file_cp progress wire format drifted"
    );
    // A target check adds its own key the same way.
    assert_eq!(
        serde_json::to_string(&Request::FileCp {
            path: String::new(),
            peer: "peer".into(),
            name: None,
            progress: false,
            target_only: true,
            stable_id: None,
        })
        .expect("serialize FileCp target check"),
        r#"{"cmd":"file_cp","path":"","peer":"peer","name":null,"target_only":true}"#,
        "file_cp target check wire format drifted"
    );
    // The send that follows names the checked node, and the check's reply carries it.
    assert_eq!(
        serde_json::to_string(&Request::FileCp {
            path: "/p".into(),
            peer: "peer".into(),
            name: None,
            progress: true,
            target_only: false,
            stable_id: Some("nID".into()),
        })
        .expect("serialize FileCp with stable id"),
        r#"{"cmd":"file_cp","path":"/p","peer":"peer","name":null,"progress":true,"stable_id":"nID"}"#,
        "file_cp stable id wire format drifted"
    );
    assert_eq!(
        serde_json::to_string(&Response::FileCpTarget {
            stable_id: "nID".into(),
        })
        .expect("serialize FileCpTarget"),
        r#"{"kind":"file_cp_target","stable_id":"nID"}"#,
        "file_cp_target response wire format drifted"
    );
    // A pre-`name` daemon's `file_cp` JSON (no `name` key) must still parse — `#[serde(default)]`
    // back-compat, so a mixed-version CLI/daemon pair doesn't break on the new field.
    let parsed: Request = serde_json::from_str(r#"{"cmd":"file_cp","path":"/p","peer":"x"}"#)
        .expect("parse file_cp without name (back-compat)");
    assert!(matches!(
        parsed,
        Request::FileCp {
            name: None,
            progress: false,
            target_only: false,
            ..
        }
    ));
}

/// 5. WATCH wake-edge regression (the lost-wakeup fix in `Backend::finish_up`).
///
/// ## The bug this guards
///
/// The lifecycle watch channel (advanced by `bump_generation`) is the ONLY thing that makes
/// `stream_watch` (src/server.rs) re-derive a fresh per-device state receiver. A `status --watch`
/// parked on `watch_lifecycle()` while the node is down has taken the device-less (`None`) arm and is
/// NOT attached to any device's own state receiver — so the ONLY way it ever learns a device appeared
/// is a lifecycle bump waking its outer loop to re-derive.
///
/// `begin_up` bumps the generation while `self.device` is still `None` (the device is built off-lock
/// and installed later in `finish_up`). Before the fix, `finish_up` installed the device with NO
/// bump. The losing interleaving: the parked watcher wakes on `begin_up`'s bump, re-derives while the
/// device is STILL absent (emits another device-less snapshot, re-parks), then `finish_up` installs
/// the device silently — and the watcher waits forever for a generation change that already fired,
/// deaf to the device's own state receiver it never attached to. The Connecting→Running transition
/// (which flows only on that unattached receiver) never reaches the watch: it silently hangs on a
/// stale device-less snapshot. The fix makes the device-installed transition its own wake edge by
/// bumping the generation in `finish_up` right after the device is installed.
///
/// ## What this test proves (and its honest scope)
///
/// This test exercises the WAKE MECHANISM end-to-end through the real `server::serve` →
/// `stream_watch` path over the socket: it parks a real `Watch` stream on a down node, then drives a
/// real lifecycle generation bump on the shared backend via the public API and asserts that a NEW
/// snapshot is delivered to the parked watcher **within a bounded timeout** — i.e. the watcher woke,
/// its outer loop re-derived, and it re-snapshotted. A regression that breaks lifecycle-bump-driven
/// re-derivation (the class of bug the fix lives in) makes the second read TIME OUT, and the bounded
/// read turns that into a test FAILURE instead of an infinite hang.
///
/// Scope: this harness deliberately never joins a tailnet, so it cannot install a real
/// `tailscale::Device` (the engine handshake is a live network call with no offline/mock constructor),
/// and `finish_up`'s SUCCESS path — the exact line the fix adds — is only reachable with a live
/// device. The full "watch across a real `up`, observe Connecting→Running after the device installs"
/// assertion therefore belongs to the headscale-gated e2e (tests/headscale_e2e.rs), where a real
/// device IS installed. Here we pin the underlying invariant the fix depends on: a lifecycle bump
/// (the same kind `finish_up` now emits on device install) is an observable wake edge that drives
/// `stream_watch` to deliver a fresh snapshot to an already-parked watcher.
#[tokio::test]
async fn watch_redrives_on_lifecycle_bump_after_parking_on_down_node() {
    let harness = Harness::start().await;

    // Park a Watch stream on the DOWN node and read the first (device-less) snapshot. A fresh,
    // never-up'd node derives to NoState/Stopped with no engine; `stream_watch` emits this snapshot
    // unconditionally, then takes its `None` (no-device) arm and parks on `life.changed()`.
    let (_watch_write, mut watch_reader, first) = harness.open_watch_stream().await;
    let first_state = match first {
        Response::Status(report) => {
            assert!(
                report.state == "NoState" || report.state == "Stopped",
                "the first watch snapshot on a down node must be a device-less state, got {:?}",
                report.state
            );
            assert!(
                report.self_ipv4.is_none(),
                "a device-less watch snapshot has no tailnet IPv4"
            );
            report.state
        }
        other => panic!("expected a Response::Status as the first watch snapshot, got {other:?}"),
    };

    // Before doing anything else, prove no SECOND snapshot arrives on its own: with no lifecycle
    // change, the watcher stays correctly parked (this also makes the post-bump arrival meaningful —
    // it is the bump that wakes it, not noise).
    assert!(
        try_read_watch_status(&mut watch_reader, Duration::from_millis(300))
            .await
            .is_none(),
        "a parked watcher must NOT emit a second snapshot without a lifecycle change"
    );

    // Drive a REAL lifecycle generation bump on the shared backend via the public API. `begin_up`
    // bumps the generation (exactly as it does at the start of a real `up`, and the same kind of bump
    // the fix now also emits from `finish_up` when the device is installed). We do this directly on
    // the retained backend handle rather than over the socket so the test needs no engine: `begin_up`
    // only prepares config + persists prefs + bumps — no network, no device. (It leaves `device:
    // None`, faithfully mirroring the window in a real `up` between `begin_up` and `finish_up`.)
    {
        let mut be = harness.backend.lock().await;
        let _pending = be
            .begin_up(tailscaled_rs::ipn::UpOptions::default(), None)
            .await
            .expect("begin_up prepares config + bumps generation offline (no engine)");
        // (We intentionally drop `_pending` without a matching `finish_up`: this test isolates the
        // WAKE edge, not a full bring-up. A real `finish_up` is what the headscale e2e exercises.)
    }

    // The crux: the parked watcher must wake on that bump, re-derive at the top of its outer loop,
    // and deliver a NEW snapshot — within a bounded window. Before the class of fix this guards, a
    // missing wake edge would leave it parked and this read would HANG; the bounded read turns a
    // regression into a prompt FAILURE.
    let second = try_read_watch_status(&mut watch_reader, Duration::from_secs(5))
        .await
        .expect(
            "after a lifecycle bump, the parked watcher MUST deliver a new snapshot (lost wakeup: \
             the watch hung waiting for a wake edge that never came)",
        );
    match second {
        Response::Status(report) => {
            // The node is still device-less here (no `finish_up`/engine). `begin_up` set the intent to
            // up with no device installed, which derives to `NeedsLogin` ("wants up but no engine →
            // needs (re)auth") — notably the very stale state the bug would hang the watch on. The
            // POINT is that a fresh snapshot was DELIVERED AT ALL, proving the wake edge fired and the
            // watcher re-derived; and it reflects the NEW intent (`want_running`), proving it really
            // re-snapshotted post-bump rather than replaying the first.
            assert_eq!(
                report.state, "NeedsLogin",
                "post-begin_up the device-less node wants up with no engine → NeedsLogin, got {:?}",
                report.state
            );
            assert!(
                report.want_running,
                "after begin_up the intent is up, so the re-derived snapshot must report want_running"
            );
            assert!(
                report.self_ipv4.is_none(),
                "the re-derived snapshot is still device-less, so it has no tailnet IPv4"
            );
        }
        other => panic!("expected a Response::Status as the second watch snapshot, got {other:?}"),
    }

    // Sanity: the first snapshot was a real, decoded status (not an artifact) — keeps the unused
    // binding meaningful and documents that we compared the same response shape across both reads.
    assert!(
        first_state == "NoState" || first_state == "Stopped",
        "first watch state should have been device-less"
    );

    // Drop the watch connection before tearing down so `stream_watch` observes the client hangup and
    // its task ends cleanly (otherwise the lingering reader could outlive the serve task).
    drop(watch_reader);
    drop(_watch_write);
    harness.shutdown_and_verify().await;
}

/// 6. WATCH wake-edge invariant, unit-pinned: a fresh `watch_lifecycle()` subscriber observes the
/// generation ADVANCE across the up path's bump — the observable wake edge the `finish_up` fix relies
/// on. This is the narrow, engine-free assertion that pins the mechanism the fix builds on: that the
/// lifecycle channel a parked `stream_watch` subscribes to genuinely fires (and carries a strictly
/// greater generation) when the up path bumps. `begin_up` is the reachable offline bump; the fix adds
/// a second bump of the SAME kind in `finish_up` on device install (covered end-to-end where a real
/// device can be installed: tests/headscale_e2e.rs).
#[tokio::test]
async fn lifecycle_subscriber_observes_generation_advance_on_up_path() {
    let harness = Harness::start().await;

    // A fresh subscriber starts synced to the current generation (it only wakes on strictly later
    // events) — exactly how `stream_watch` subscribes before its first snapshot.
    let mut life = {
        let be = harness.backend.lock().await;
        be.watch_lifecycle()
    };
    let gen_before = *life.borrow_and_update();

    // Drive the reachable offline bump (the start-of-`up` edge).
    {
        let mut be = harness.backend.lock().await;
        be.begin_up(tailscaled_rs::ipn::UpOptions::default(), None)
            .await
            .expect("begin_up bumps the generation offline");
    }

    // The subscriber must see a change, carrying a strictly greater generation. Bounded so a broken
    // notification FAILS rather than hangs.
    tokio::time::timeout(Duration::from_secs(5), life.changed())
        .await
        .expect("watch_lifecycle subscriber must wake on the up-path bump (no wake edge = hang)")
        .expect("lifecycle sender must still be live");
    let gen_after = *life.borrow();
    assert!(
        gen_after > gen_before,
        "the up-path bump must advance the generation a parked watcher sees ({gen_before} -> \
         {gen_after}); this wake edge is what the finish_up fix adds for the device-installed \
         transition"
    );

    harness.shutdown_and_verify().await;
}

/// Profiles over the wire (Go `tailscale switch` / `switch --list` / `switch remove`, ported in
/// `cmd/tailscale/cli/switch.go`): the three LocalAPI verbs a multi-account CLI drives, exercised
/// end-to-end through the real server so the reply *messages* — the only thing the user sees — are
/// pinned alongside the state changes.
///
/// The interesting cases are the refusals and the no-op, because those are the ones a caller cannot
/// verify for itself: a `switch` to a profile that does not exist must refuse rather than create one,
/// a `switch` to the profile you are already on must not claim it switched, and a `switch remove` of
/// a profile that does not exist must not claim it removed one.
#[tokio::test]
async fn profile_switch_list_and_remove_round_trip_over_the_wire() {
    let harness = Harness::start().await;

    // A fresh daemon is on the implicit default profile, which is the only one listed.
    match harness.round_trip(r#"{"cmd":"profile_list"}"#).await {
        Response::Profiles { profiles } => {
            assert_eq!(
                profiles.len(),
                1,
                "fresh daemon has only the default profile"
            );
            assert_eq!(profiles[0].id, "default");
            assert!(profiles[0].current, "the default profile must be current");
        }
        other => panic!("expected Response::Profiles, got {other:?}"),
    }

    // A switch to a target that names no profile is REFUSED, and creates nothing — Go's
    // `switchProfile` prints `No profile named %q` and exits 1. This is the shape a typo takes, and
    // the daemon used to answer it by tearing the node down into a profile nobody asked for.
    match harness
        .round_trip(r#"{"cmd":"switch_profile","target":"work"}"#)
        .await
    {
        Response::Error { message } => assert_eq!(message, r#"No profile named "work""#),
        other => panic!("expected Response::Error switching to an unknown profile, got {other:?}"),
    }
    // ...and the refused target really was not created: still just the default profile, still current.
    match harness.round_trip(r#"{"cmd":"profile_list"}"#).await {
        Response::Profiles { profiles } => {
            assert_eq!(
                profiles.len(),
                1,
                "a refused switch must not create a profile: {profiles:?}"
            );
            assert!(profiles[0].id == "default" && profiles[0].current);
        }
        other => panic!("expected Response::Profiles, got {other:?}"),
    }

    // A stray `create` KEY on a switch is not a creation either. Nothing in a shipped release ever
    // sent one, but a switch request is the place a mixed pair could grow an extra field, and the
    // daemon must not read a field it does not model as consent to create: the refusal is unchanged.
    match harness
        .round_trip(r#"{"cmd":"switch_profile","target":"work","create":true}"#)
        .await
    {
        Response::Error { message } => assert_eq!(
            message, r#"No profile named "work""#,
            "an unmodelled field must not turn a switch into a creation"
        ),
        other => panic!("expected Response::Error, got {other:?}"),
    }

    // Creating it is its own request (`tnet switch --new work`), which activates it. The profile
    // has never registered, so the reply says so (Go's post-switch `NeedsLogin` arm) rather than
    // claiming a connection.
    match harness
        .round_trip(r#"{"cmd":"create_profile","id":"work"}"#)
        .await
    {
        Response::Ok { message } => {
            assert!(
                message.contains("switched to profile \"work\"") && message.contains("log in"),
                "unexpected switch message: {message:?}"
            );
        }
        other => panic!("expected Response::Ok from switch, got {other:?}"),
    }
    // Asking to create it a second time is refused — `create_profile` never adopts an existing
    // profile. This is the pairing an older daemon would have got wrong had creation been a flag on
    // `switch_profile`: dropping the flag, it would have ACTIVATED "work" instead of refusing.
    match harness
        .round_trip(r#"{"cmd":"create_profile","id":"work"}"#)
        .await
    {
        Response::Error { message } => assert!(
            message.contains("already exists"),
            "unexpected refusal: {message:?}"
        ),
        other => panic!("expected Response::Error re-creating a profile, got {other:?}"),
    }

    // Both profiles are now listed, with the marker moved to "work".
    match harness.round_trip(r#"{"cmd":"profile_list"}"#).await {
        Response::Profiles { profiles } => {
            let work = profiles
                .iter()
                .find(|p| p.id == "work")
                .expect("work must be listed after the switch");
            assert!(work.current, "work must be the current profile");
            assert!(
                profiles.iter().any(|p| p.id == "default" && !p.current),
                "default must still be listed, no longer current"
            );
        }
        other => panic!("expected Response::Profiles, got {other:?}"),
    }

    // Switching to the profile we are ALREADY on changes nothing and says exactly that (Go:
    // `Already on account %q`, exit 0) — it must not report a switch that did not happen.
    match harness
        .round_trip(r#"{"cmd":"switch_profile","target":"work"}"#)
        .await
    {
        Response::Ok { message } => {
            assert_eq!(message, "already on profile \"work\"");
        }
        other => panic!("expected Response::Ok from the no-op switch, got {other:?}"),
    }

    // Removing the CURRENT profile removes nothing and SUCCEEDS, exactly as Go's `removeProfile`
    // does (`Already on account %q`, `os.Exit(0)`) — a script that walks the profile list and
    // removes each one must not die on the active one. The reply says nothing was removed.
    match harness
        .round_trip(r#"{"cmd":"delete_profile","target":"work"}"#)
        .await
    {
        Response::Ok { message } => assert_eq!(
            message,
            "already on profile \"work\"; not removed — switch away first to remove it"
        ),
        other => panic!("expected Response::Ok removing the current profile, got {other:?}"),
    }
    // ...and it really is still there, node key and all.
    match harness.round_trip(r#"{"cmd":"profile_list"}"#).await {
        Response::Profiles { profiles } => assert!(
            profiles.iter().any(|p| p.id == "work"),
            "the current profile must survive its own `switch remove`"
        ),
        other => panic!("expected Response::Profiles, got {other:?}"),
    }

    // Removing a profile that does not exist is refused too (Go: `No profile named %q`), rather than
    // silently reported as a successful removal.
    match harness
        .round_trip(r#"{"cmd":"delete_profile","target":"nonesuch"}"#)
        .await
    {
        Response::Error { message } => assert_eq!(message, r#"No profile named "nonesuch""#),
        other => panic!("expected Response::Error removing an unknown profile, got {other:?}"),
    }

    // Switch back to the default profile, then the removal of "work" is accepted.
    match harness
        .round_trip(r#"{"cmd":"switch_profile","target":"default"}"#)
        .await
    {
        Response::Ok { message } => assert!(
            message.contains("switched to profile \"default\""),
            "unexpected switch-back message: {message:?}"
        ),
        other => panic!("expected Response::Ok switching back, got {other:?}"),
    }
    match harness
        .round_trip(r#"{"cmd":"delete_profile","target":"work"}"#)
        .await
    {
        Response::Ok { message } => assert_eq!(message, "removed profile \"work\""),
        other => panic!("expected Response::Ok removing work, got {other:?}"),
    }

    // Gone from the listing, and the state dir no longer holds its per-profile directory.
    match harness.round_trip(r#"{"cmd":"profile_list"}"#).await {
        Response::Profiles { profiles } => {
            assert!(
                !profiles.iter().any(|p| p.id == "work"),
                "the removed profile must not still be listed"
            );
        }
        other => panic!("expected Response::Profiles, got {other:?}"),
    }
    assert!(
        !tokio::fs::try_exists(harness.state_dir.join("profiles").join("work"))
            .await
            .unwrap(),
        "removing a profile must remove its on-disk prefs/key directory"
    );

    harness.shutdown_and_verify().await;
}

/// `debug statedir` must answer from the DAEMON, not from the CLI's own environment.
///
/// Go's `runPrintStateDir` (`cmd/tailscale/cli/debug.go` @ v1.100.0) round-trips
/// `DebugResultJSON(ctx, "statedir")` and prints the daemon's answer, because the daemon's state dir
/// is whatever *it* resolved at boot. The configuration that motivates the command is exactly the one
/// where the two disagree: a `tailnetd` whose environment sets the state dir, and a `tnet` whose does
/// not (or sets a different one). This drives both halves of that — the wire verb against a real
/// daemon, and the built `tnet` binary run with `$TAILNETD_STATE_DIR` pointing somewhere else.
#[tokio::test]
async fn debug_statedir_answers_from_the_daemon_not_the_cli_environment() {
    let harness = Harness::start().await;
    let daemon_dir = harness.state_dir.display().to_string();

    // The wire verb: the daemon reports the dir it was loaded with — with the node down (no engine),
    // like Go's, which reads `TailscaleVarRoot()` and never touches the datapath.
    match harness.round_trip(r#"{"cmd":"debug_state_dir"}"#).await {
        Response::StateDir { dir } => assert_eq!(
            dir, daemon_dir,
            "the daemon must report the state dir it is actually using"
        ),
        other => panic!("expected Response::StateDir, got {other:?}"),
    }

    // A decoy for the CLI's environment: a path the daemon has never heard of. The CLI's cascade
    // resolves it (`$TAILNETD_STATE_DIR` wins outright), so any answer computed CLI-side shows up
    // here instead of the daemon's dir. Never created — nothing may depend on it existing.
    let decoy = std::env::temp_dir().join(format!("tailnetd-decoy-{}", std::process::id()));
    let decoy_str = decoy.display().to_string();

    // The built `tnet`, pointed at this daemon's socket, with the decoy in its environment.
    let socket = harness.socket_path.clone();
    let decoy_env = decoy.clone();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_tnet"))
            .arg("--socket")
            .arg(&socket)
            .args(["debug", "statedir"])
            .env("TAILNETD_STATE_DIR", &decoy_env)
            .output()
            .expect("the `tnet` binary built for this test should run")
    })
    .await
    .expect("tnet subprocess join");
    assert!(
        out.status.success(),
        "`tnet debug statedir` should exit 0 against a running daemon; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(
        stdout,
        format!("{daemon_dir}\n"),
        "Go prints the daemon's path and nothing else, so a script can consume it"
    );
    assert!(
        !stdout.contains(&decoy_str),
        "the CLI's own $TAILNETD_STATE_DIR must not reach the answer: {stdout:?}"
    );

    // `--local` is the other question, and it still answers it: the CLI's own resolution plus the
    // cascade rule that won — the fork's report, kept because it needs no daemon.
    let decoy_env = decoy.clone();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_tnet"))
            .args(["debug", "statedir", "--local"])
            .env("TAILNETD_STATE_DIR", &decoy_env)
            .output()
            .expect("the `tnet` binary built for this test should run")
    })
    .await
    .expect("tnet --local subprocess join");
    assert!(
        out.status.success(),
        "`debug statedir --local` should exit 0"
    );
    let local_stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        local_stdout.contains(&decoy_str) && local_stdout.contains("$TAILNETD_STATE_DIR"),
        "--local must report the CLI's resolution and the rule that chose it: {local_stdout:?}"
    );
    assert!(
        !tokio::fs::try_exists(&decoy).await.unwrap(),
        "`debug statedir` must never create the dir it reports"
    );

    harness.shutdown_and_verify().await;
}

/// `debug portmap` STREAMS its log over the connection and then closes it — unlike every other
/// one-shot verb, which answers with a single line. This drives the real server branch end to end:
/// send the request, read frames until EOF, and check the run narrated itself the way Go's does.
///
/// The gateway is pinned to a documentation-range address (RFC 5737 TEST-NET-1) that nothing can
/// answer on, and `"ty":"pmp"` keeps the run to NAT-PMP alone. That second half matters: the UPnP
/// leg discovers over the SSDP *multicast* group on port 1900, which the gateway override does
/// not constrain, so on a LAN with a real IGD it would find one and the run would narrate a fourth
/// line. Restricted to NAT-PMP, the only packet that leaves is addressed to the unroutable gateway,
/// so the run is deterministic wherever it executes: it reports the gateway it used, reports that
/// nothing answered, and stops.
#[tokio::test]
async fn debug_portmap_streams_its_log_then_closes_the_connection() {
    let harness = Harness::start().await;

    let stream = UnixStream::connect(&harness.socket_path)
        .await
        .expect("CLI connect to LocalAPI socket for debug portmap");
    let (read_half, mut write_half) = stream.into_split();
    write_half
        .write_all(
            b"{\"cmd\":\"debug_portmap\",\"duration_ms\":500,\"ty\":\"pmp\",\"gateway_and_self\":\"192.0.2.1/192.0.2.2\"}\n",
        )
        .await
        .expect("write debug portmap request");
    write_half.flush().await.expect("flush request");

    let mut reader = BufReader::new(read_half);
    let mut lines = Vec::new();
    loop {
        let mut buf = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut buf))
            .await
            .expect("the run is bounded by its own duration, so the stream must end")
            .expect("read portmap stream line");
        if n == 0 {
            // The daemon closed the connection: the run is over. That EOF is what the CLI stops on.
            break;
        }
        let trimmed = buf.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Response>(trimmed).expect("portmap frame is Response JSON") {
            Response::PortmapLog { line } => lines.push(line),
            other => panic!("expected PortmapLog frames, got {other:?}"),
        }
    }

    assert_eq!(
        lines,
        vec![
            "gw=192.0.2.1; self=192.0.2.2".to_string(),
            "Probe: {PCP:false PMP:false UPnP:false}".to_string(),
            "no portmapping services available".to_string(),
        ],
        "the streamed run must read exactly like `tailscale debug portmap` on a network with no \
         port-mapping service"
    );

    harness.shutdown_and_verify().await;
}

/// A `--type` the port mapper does not know is refused with Go's message — the daemon's 400 —
/// before anything is probed, and it arrives as a single `Response::Error` rather than a log frame,
/// so the CLI can exit non-zero.
#[tokio::test]
async fn debug_portmap_refuses_an_unknown_type() {
    let harness = Harness::start().await;

    match harness
        .round_trip(r#"{"cmd":"debug_portmap","duration_ms":500,"ty":"natpmp"}"#)
        .await
    {
        Response::Error { message } => assert_eq!(message, "unknown portmap debug type"),
        other => panic!("expected Response::Error for a bad --type, got {other:?}"),
    }

    harness.shutdown_and_verify().await;
}

/// The `policy` mask bit (Go `ipn.NotifySysPolicyChanges`, `1 << 17`) end to end over the real
/// socket: a masked `Watch` asking only for policy must get the effective snapshot as its FIRST
/// frame, and a fresh snapshot pushed to it whenever the policy actually CHANGES — and nothing
/// otherwise. Go's `rsop.(*Policy).reloadNow` invokes the change callbacks under
/// `if old != nil && !old.EqualItems(new)`, so a forced `Policy.Reload()` over a store that has not
/// moved notifies no watcher. This test owns the *negative* half of that rule.
///
/// Why this matters here more than upstream: policy outranks local prefs on every write in this
/// fork, so a `tnet set` that appears to do nothing is explained by a policy row. Before this bit the
/// only way to see that row was to ask for it (`syspolicy list`), which cannot distinguish "policy
/// unchanged" from "policy changed and I have not asked again".
///
/// Honest scope. This harness registers no `--syspolicy-file`, so the snapshot is the empty-but-valid
/// device-scope report a daemon without a policy source resolves — which is the point being pinned:
/// the frame is *present*, carrying a scope and an (empty) row list, rather than absent. The rows a
/// real file produces are pinned where a source is actually registered (tests/syspolicy_file.rs),
/// and they are the same rows by construction: both come from `Backend::policy_snapshot`.
///
/// The *positive* edge — a real change waking a parked socket watcher and producing a second frame —
/// is `tests/syspolicy_watch.rs`, which is its own test binary because the only thing in this build
/// that moves the effective policy is registering a source, and the registry is process-global: a
/// registration here would change the empty snapshot the other tests in this binary resolve.
///
/// The `syspolicy reload` below is invoked on the backend API rather than over a second socket
/// connection purely so the assertion is about the notify path and nothing else; it is the identical
/// call `server::serve` dispatches the `syspolicy_reload` verb to.
#[tokio::test]
async fn a_policy_masked_watch_front_loads_the_snapshot_and_stays_quiet_on_an_unchanged_reload() {
    let harness = Harness::start().await;

    let stream = UnixStream::connect(&harness.socket_path)
        .await
        .expect("CLI connect to LocalAPI socket for a policy watch");
    let (read_half, mut write_half) = stream.into_split();
    // Only the `policy` bit: a management agent that just wants to know when the administrator
    // changed something asks for nothing else. Any mask bit selects the Notify path.
    write_half
        .write_all(b"{\"cmd\":\"watch\",\"policy\":true}\n")
        .await
        .expect("write masked watch request");
    write_half.flush().await.expect("flush watch request");
    let mut reader = BufReader::new(read_half);

    // Go documents `NotifySysPolicyChanges` as causing "the first Notify message, which is sent
    // immediately, to contain the current effective snapshot" — so the front-load is part of the
    // bit's contract, not an optimisation. A bounded read, so a regression FAILS instead of hanging.
    let first = try_read_watch_status(&mut reader, Duration::from_secs(5))
        .await
        .expect("a policy-masked watch must send its snapshot immediately, before any change");
    let Response::Notify(first) = first else {
        panic!("a masked watch streams Notify frames, got {first:?}");
    };
    let snapshot = first
        .policy
        .as_ref()
        .expect("the first frame of a policy-masked watch carries the policy");
    assert_eq!(
        snapshot.scope, "Device",
        "the daemon resolves the device scope, as Go's `setting.DefaultScope()` does"
    );
    assert!(
        snapshot.settings.is_empty(),
        "this harness registers no policy source, so the snapshot is empty-but-present"
    );
    assert!(
        first.state.is_none() && first.net_map.is_none() && first.prefs.is_none(),
        "a policy-only watch must not be sent fields it did not ask for: {first:?}"
    );

    // Nothing has changed, so nothing more may arrive.
    assert!(
        try_read_watch_status(&mut reader, Duration::from_millis(300))
            .await
            .is_none(),
        "a parked policy watcher must stay quiet while the policy does not move"
    );

    // A forced re-read. It answers with the snapshot — and must leave the parked watcher exactly as
    // quiet as it was, because it re-resolved the rows that watcher already holds. `Notify.Policy`
    // means "the effective policy changed"; a frame here would assert a change that did not happen,
    // and a management agent acting on policy frames would re-apply on every operator `reload`.
    let Response::Policy(reloaded) = Backend::syspolicy_reload() else {
        panic!("syspolicy_reload must reply with a policy report");
    };
    assert_eq!(
        &reloaded, snapshot,
        "the reload re-resolved the very rows the front-loaded frame carried — one producer, so the \
         notify stream cannot drift from the one-shot read"
    );

    assert!(
        try_read_watch_status(&mut reader, Duration::from_secs(1))
            .await
            .is_none(),
        "a `syspolicy reload` that resolved the same rows must push no policy frame: Go invokes the \
         change callbacks only under `!old.EqualItems(new)`"
    );

    harness.shutdown_and_verify().await;
}

/// The `suggested_exit_node` mask bit (Go `ipn.NotifyInitialSuggestedExitNode`, `1 << 10`) end to
/// end over the real socket. The unit tests in `src/ipn/mod.rs` pin the cell and the ones in
/// `src/server.rs` pin the frame writer; this is the wiring between them — a
/// `Backend::publish_suggested_exit_node` call reaching a watcher parked in `server::serve`.
///
/// Pinned here, on a device-less daemon:
///
/// 1. **No pick is front-loaded.** A suggestion has to be ranked by a live engine, so on a down node
///    the first frame has only the daemon's version (Go makes a `Notify` with `Version` for every
///    watch with an initial bit, `ipn/ipnlocal/local.go:4099-4101`). After it the stream is silent,
///    and that silence is what gives the next frame meaning.
/// 2. **A publish reaches the parked watcher** with the bare stable id (Go's
///    `Notify.SuggestedExitNode` is the `StableNodeID`, not the display name) and no field the
///    watch did not ask for.
/// 3. **The same pick again is not a frame.** Go's `suggestExitNodeLocked` sends only under
///    `prevSuggestion != res.ID`, so recomputing a stable answer costs nothing on the bus. A moved
///    pick afterwards does produce a frame, which shows the silence came from that guard and not
///    from a stream that had stopped delivering.
/// 4. **A pick going away is a frame with an empty id.** In Go, "no eligible candidate" is an empty
///    response with a nil error, so `suggestExitNodeLocked` compares `""` with the last pick and
///    sends `SuggestedExitNode: &""`. The empty id is present, not absent, so a client can tell
///    "withdrawn" from "unchanged".
///
/// Out of reach here, and why:
///
/// - **The front-load itself.** Go's `NotifyInitialSuggestedExitNode` computes a suggestion when
///   the watch opens. Here that is `Backend::front_load_suggested_exit_node`, which runs only
///   against a `Running` engine device; this harness has no engine and no tailnet, so it cannot
///   reach that code at all. The frame it writes is the one `emit_suggested_exit_node_frame`
///   writes, which the emitter test in `src/server.rs` pins.
/// - **The recompute triggers.** The daemon recomputes on every engine netmap and on an
///   `AllowedSuggestedExitNodes` change, from a task bound to the device. With no device there is
///   no such task; the trigger logic has its own unit tests in `src/ipn/mod.rs`.
///
/// The publish goes through the backend API rather than an `exit-node suggest` on a second
/// connection because the engine call that verb wraps needs a live device. It is the same
/// `publish_suggested_exit_node` call `Backend::suggest_exit_node` makes with the engine's answer,
/// so everything after the engine is the path a real suggestion takes.
#[tokio::test]
async fn a_suggestion_masked_watch_is_quiet_until_a_pick_moves() {
    fn picked(id: &str, name: &str) -> Response {
        Response::ExitNodeSuggestion {
            suggestion: Some(ExitNodeSuggestionView {
                id: id.to_string(),
                name: name.to_string(),
            }),
        }
    }

    let harness = Harness::start().await;

    // Only the `suggested_exit_node` bit: a client that wants to show "we recommend X" asks for
    // nothing else.
    let (_w, mut r) = open_masked_watch(
        &harness,
        b"{\"cmd\":\"watch\",\"suggested_exit_node\":true}\n",
    )
    .await;

    // (1) No device, so no suggestion to front-load, and no `initial_state`, so no session id: the
    // first frame has the version alone, and then the stream is silent. The wait also gives `serve`
    // time to subscribe this watcher before the publish below.
    let first = read_notify(&mut r, "a watch with an initial bit gets a first frame").await;
    assert_eq!(
        first,
        tailscaled_rs::localapi::NotifyView {
            version: first.version.clone(),
            ..Default::default()
        }
    );
    assert!(first.version.is_some(), "{first:?}");
    assert!(
        try_read_watch_status(&mut r, Duration::from_millis(300))
            .await
            .is_none(),
        "a suggestion-only watch on a device-less daemon is sent nothing after its first frame"
    );

    // (2) The first pick of the run is a change, so every watcher hears it.
    assert!(
        harness
            .backend
            .lock()
            .await
            .publish_suggested_exit_node(&picked("nStableAms1CNTRL", "amsterdam")),
        "the first pick of the run is a change and must publish"
    );
    let frame = read_notify(
        &mut r,
        "a published exit-node suggestion must reach a parked suggestion watcher",
    )
    .await;
    assert_eq!(
        frame.suggested_exit_node.as_deref(),
        Some("nStableAms1CNTRL"),
        "the frame carries the bare stable id, not the display name: {frame:?}"
    );
    assert!(
        frame.state.is_none()
            && frame.error.is_none()
            && frame.browse_to_url.is_none()
            && frame.net_map.is_none()
            && frame.self_change.is_none()
            && frame.prefs.is_none()
            && frame.policy.is_none()
            && frame.initial_status.is_none()
            && frame.session_id.is_none(),
        "a suggestion-only watch must not be sent fields it did not ask for: {frame:?}"
    );

    // (3) The same pick recomputed is not news. Without the guard every `exit-node suggest` and
    // every other watcher's front-load would wake this one with a value it already holds.
    assert!(
        !harness
            .backend
            .lock()
            .await
            .publish_suggested_exit_node(&picked("nStableAms1CNTRL", "amsterdam")),
        "an unchanged pick must not republish"
    );
    assert!(
        try_read_watch_status(&mut r, Duration::from_millis(300))
            .await
            .is_none(),
        "an unchanged pick must not produce a second frame"
    );

    // The pick moves: the stream is still live, and the silence above was the guard.
    assert!(
        harness
            .backend
            .lock()
            .await
            .publish_suggested_exit_node(&picked("nStableFra2CNTRL", "frankfurt")),
        "a different pick is a change and must publish"
    );
    let moved = read_notify(
        &mut r,
        "a moved exit-node suggestion must reach the same parked watcher",
    )
    .await;
    assert_eq!(
        moved.suggested_exit_node.as_deref(),
        Some("nStableFra2CNTRL"),
        "the frame carries the new pick: {moved:?}"
    );

    // (4) No eligible candidate any more: Go sends `SuggestedExitNode: &""`, and so does this.
    assert!(
        harness
            .backend
            .lock()
            .await
            .publish_suggested_exit_node(&Response::ExitNodeSuggestion { suggestion: None }),
        "a pick going away is a change and must publish"
    );
    let cleared = read_notify(
        &mut r,
        "a withdrawn exit-node suggestion must reach the same parked watcher",
    )
    .await;
    assert_eq!(
        cleared.suggested_exit_node.as_deref(),
        Some(""),
        "the withdrawn suggestion is Go's empty StableNodeID, present on the wire: {cleared:?}"
    );

    harness.shutdown_and_verify().await;
}

/// The `initial_status` mask bit (Go `ipn.NotifyInitialStatus`, `1 << 14`) end to end over the real
/// socket. Before it, a watcher that wanted a snapshot and a stream opened a second connection for
/// `status` and could not tell which of the two had seen a transition first.
///
/// Pinned here: the snapshot is in the FIRST frame of the session, together with the other
/// front-loads; it is the same report the `status` verb answers with; it is sent once and never
/// again; and a status-only watch is sent nothing else.
///
/// Honest scope. The harness backend never comes up, so the report is a down node's — no netmap,
/// so no peers — which is also what `status` reports for it. Peers on a `Running` node cannot be
/// exercised without an engine and a control server; they come from the same `Backend::status` call
/// by construction.
#[tokio::test]
async fn an_initial_status_watch_front_loads_the_status_report_once() {
    let harness = Harness::start().await;

    let Response::Status(one_shot) = harness.round_trip(r#"{"cmd":"status"}"#).await else {
        panic!("the status verb must answer with a status report");
    };

    // Status-only: nothing but the snapshot may arrive, and nothing after it while the node is idle.
    let stream = UnixStream::connect(&harness.socket_path)
        .await
        .expect("CLI connect to LocalAPI socket for a status watch");
    let (read_half, mut write_half) = stream.into_split();
    write_half
        .write_all(b"{\"cmd\":\"watch\",\"initial_status\":true}\n")
        .await
        .expect("write masked watch request");
    write_half.flush().await.expect("flush watch request");
    let mut reader = BufReader::new(read_half);

    let first = try_read_watch_status(&mut reader, Duration::from_secs(5))
        .await
        .expect("an initial_status watch must send its snapshot immediately");
    let Response::Notify(first) = first else {
        panic!("a masked watch streams Notify frames, got {first:?}");
    };
    assert_eq!(
        first.initial_status.as_deref(),
        Some(&one_shot),
        "the snapshot must be the very report the `status` verb answers with, so watch and status \
         cannot drift"
    );
    assert!(
        first.state.is_none()
            && first.net_map.is_none()
            && first.prefs.is_none()
            && first.policy.is_none()
            && first.suggested_exit_node.is_none()
            && first.session_id.is_none(),
        "a status-only watch must not be sent fields it did not ask for: {first:?}"
    );
    assert!(
        try_read_watch_status(&mut reader, Duration::from_millis(300))
            .await
            .is_none(),
        "the snapshot is sent once; an idle status-only watcher must stay quiet"
    );
    drop(write_half);
    drop(reader);

    // With prefs and policy asked for too, the one first frame has all three, and no later frame
    // repeats the snapshot.
    let stream = UnixStream::connect(&harness.socket_path)
        .await
        .expect("CLI connect to LocalAPI socket for a combined watch");
    let (read_half, mut write_half) = stream.into_split();
    write_half
        .write_all(b"{\"cmd\":\"watch\",\"prefs\":true,\"policy\":true,\"initial_status\":true}\n")
        .await
        .expect("write masked watch request");
    write_half.flush().await.expect("flush watch request");
    let mut reader = BufReader::new(read_half);

    let mut frames = Vec::new();
    while let Some(resp) = try_read_watch_status(&mut reader, Duration::from_millis(500)).await {
        let Response::Notify(view) = resp else {
            panic!("a masked watch streams Notify frames, got {resp:?}");
        };
        frames.push(view);
    }
    // Not an exact frame count: the policy tick channel is process-global, so a policy change in a
    // test running alongside this one may legitimately push an extra policy frame.
    assert_eq!(
        frames.first().and_then(|f| f.initial_status.as_deref()),
        Some(&one_shot),
        "the status snapshot must be in the session's first frame: {frames:?}"
    );
    assert!(
        frames[1..].iter().all(|f| f.initial_status.is_none()),
        "no frame after the first may carry the snapshot again: {frames:?}"
    );
    assert!(
        frames[0].prefs.is_some() && frames[0].policy.is_some(),
        "the prefs and policy front-loads share the snapshot's frame: {frames:?}"
    );

    // With `initial_state` too, the snapshot is still the first frame written, so the session id
    // rides it rather than a frame of its own.
    let stream = UnixStream::connect(&harness.socket_path)
        .await
        .expect("CLI connect to LocalAPI socket for a session watch");
    let (read_half, mut write_half) = stream.into_split();
    write_half
        .write_all(b"{\"cmd\":\"watch\",\"initial_state\":true,\"initial_status\":true}\n")
        .await
        .expect("write masked watch request");
    write_half.flush().await.expect("flush watch request");
    let mut reader = BufReader::new(read_half);
    let Some(Response::Notify(first)) =
        try_read_watch_status(&mut reader, Duration::from_secs(5)).await
    else {
        panic!("an initial_state + initial_status watch must send a Notify frame immediately");
    };
    assert!(
        first.initial_status.is_some() && first.session_id.is_some(),
        "the session id must ride the status snapshot, the session's first frame: {first:?}"
    );

    harness.shutdown_and_verify().await;
}

/// Open a masked watch with `request` (one JSON line) and return the still-open write half plus the
/// reader. The write half must be held for the watch to stay open.
async fn open_masked_watch(
    harness: &Harness,
    request: &[u8],
) -> (
    tokio::net::unix::OwnedWriteHalf,
    BufReader<tokio::net::unix::OwnedReadHalf>,
) {
    let stream = UnixStream::connect(&harness.socket_path)
        .await
        .expect("CLI connect to LocalAPI socket for a masked watch");
    let (read_half, mut write_half) = stream.into_split();
    write_half
        .write_all(request)
        .await
        .expect("write masked watch request");
    write_half.flush().await.expect("flush watch request");
    (write_half, BufReader::new(read_half))
}

/// Read one `Notify` frame within a bounded wait, so a regression fails instead of hanging.
async fn read_notify(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    what: &str,
) -> tailscaled_rs::localapi::NotifyView {
    match try_read_watch_status(reader, Duration::from_secs(5)).await {
        Some(Response::Notify(view)) => view,
        Some(other) => panic!("a masked watch streams Notify frames, got {other:?}"),
        None => panic!("no frame arrived: {what}"),
    }
}

/// The identity fields end to end over the real socket (Go `WatchNotificationsAs` + `sendToLocked`):
/// an `initial_state` watch gets a session id on its first frame and never again, every frame states
/// the daemon's version, and a second connection gets a different id.
///
/// The device-less daemon is the case that matters: the engine has no initial state to send, and Go's
/// foreground `serve` reads exactly one frame for its id, so the id must arrive without an `up`.
#[tokio::test]
async fn an_initial_state_watch_is_given_a_session_id_once_and_a_version_always() {
    let harness = Harness::start().await;
    let Response::Version { version } = harness.round_trip(r#"{"cmd":"version"}"#).await else {
        panic!("the version verb replies with a version");
    };

    // (1) `initial_state` alone on a device-less daemon: the first frame carries only identity.
    let (_w1, mut r1) =
        open_masked_watch(&harness, b"{\"cmd\":\"watch\",\"initial_state\":true}\n").await;
    let first = read_notify(
        &mut r1,
        "an initial_state watch must send its session id immediately",
    )
    .await;
    let id1 = first
        .session_id
        .clone()
        .expect("the first frame of an initial_state watch carries the session id");
    assert_eq!(id1.len(), 16, "Go's rands.HexString(16) shape, got {id1:?}");
    assert_eq!(
        first.version.as_deref(),
        Some(version.as_str()),
        "the frame names the same version `tnet version --daemon` reports"
    );

    // (2) A second connection is a different session.
    let (_w2, mut r2) =
        open_masked_watch(&harness, b"{\"cmd\":\"watch\",\"initial_state\":true}\n").await;
    let id2 = read_notify(
        &mut r2,
        "a second initial_state watch must get its own session id",
    )
    .await
    .session_id
    .expect("the second connection's first frame carries a session id");
    assert_ne!(
        id1, id2,
        "a session id must not be reused across connections"
    );

    // (3) With a prefs front-load the id rides that first real frame, and the next frame — pushed by
    // a `down`, which persists prefs — carries the version but no id. Prefs, not policy: the prefs
    // tick belongs to this harness's backend, while a policy reload is process-global and would push
    // frames into the other policy watch test running alongside this one.
    let (_w3, mut r3) = open_masked_watch(
        &harness,
        b"{\"cmd\":\"watch\",\"initial_state\":true,\"prefs\":true}\n",
    )
    .await;
    let snapshot = read_notify(&mut r3, "the prefs front-load").await;
    assert!(
        snapshot.prefs.is_some(),
        "the first frame is the prefs snapshot: {snapshot:?}"
    );
    let id3 = snapshot
        .session_id
        .expect("the id rides the first frame written, whichever feed produced it");
    assert!(id3 != id1 && id3 != id2);
    let Response::Ok { .. } = harness.round_trip(r#"{"cmd":"down"}"#).await else {
        panic!("down on an offline node replies Ok");
    };
    let pushed = read_notify(
        &mut r3,
        "a down persists prefs and pushes a fresh prefs frame",
    )
    .await;
    assert!(
        pushed.prefs.is_some(),
        "the pushed frame is prefs: {pushed:?}"
    );
    assert_eq!(pushed.session_id, None, "no later frame repeats the id");
    assert_eq!(pushed.version.as_deref(), Some(version.as_str()));

    // (4) Without `initial_state` there is no id, as in Go — but the version is still there.
    let (_w4, mut r4) = open_masked_watch(&harness, b"{\"cmd\":\"watch\",\"prefs\":true}\n").await;
    let prefs_only = read_notify(&mut r4, "the prefs front-load").await;
    assert_eq!(prefs_only.session_id, None);
    assert_eq!(prefs_only.version.as_deref(), Some(version.as_str()));

    harness.shutdown_and_verify().await;
}

/// Go v1.106.0 watch mask refusals and `resume_ipn_bus` over the real LocalAPI socket
/// (`ipn/backend.go:309-325`, `ipn/localapi/localapi.go:888-947`).
#[tokio::test]
async fn watch_v106_refusals_and_resume_ipn_bus_over_socket() {
    let harness = Harness::start().await;

    // 1. Obsolete `initial_netmap` is refused with Go's exact error message.
    match harness
        .round_trip(r#"{"cmd":"watch","initial_netmap":true}"#)
        .await
    {
        Response::Error { message } => assert_eq!(
            message,
            "the NotifyInitialNetMap IPN bus subscription bit is no longer supported; \
             seed from NotifyInitialStatus instead"
        ),
        other => panic!("expected Error for obsolete initial_netmap, got {other:?}"),
    }

    // 2. `suspend_when_behind` without `initial_state` is refused with Go's exact error message.
    match harness
        .round_trip(r#"{"cmd":"watch","suspend_when_behind":true}"#)
        .await
    {
        Response::Error { message } => {
            assert_eq!(
                message,
                "NotifySuspendWhenBehind requires NotifyInitialState"
            );
        }
        other => {
            panic!("expected Error for suspend_when_behind without initial_state, got {other:?}")
        }
    }

    // 3. `resume_ipn_bus` for an unknown session returns an error.
    match harness
        .round_trip(r#"{"cmd":"resume_ipn_bus","session":"no-such-session"}"#)
        .await
    {
        Response::Error { message } => {
            assert!(
                message.contains("no-such-session"),
                "expected unknown session error, got {message:?}"
            );
        }
        other => panic!("expected Error for unknown session, got {other:?}"),
    }

    // 4. `resume_ipn_bus` for a live `initial_state + suspend_when_behind` session succeeds.
    let (_w, mut r) = open_masked_watch(
        &harness,
        b"{\"cmd\":\"watch\",\"initial_state\":true,\"suspend_when_behind\":true}\n",
    )
    .await;
    let first = read_notify(&mut r, "session id frame").await;
    let sid = first
        .session_id
        .expect("initial_state + suspend_when_behind watch must deliver session_id");
    let resume_req = format!(r#"{{"cmd":"resume_ipn_bus","session":"{sid}"}}"#);
    match harness.round_trip(&resume_req).await {
        Response::Ok { .. } => {}
        other => panic!("expected Ok for live session resume, got {other:?}"),
    }

    harness.shutdown_and_verify().await;
}
