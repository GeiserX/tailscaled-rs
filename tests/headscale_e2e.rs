//! Headscale-backed end-to-end test (tsd-7ie): a real join → netmap → down flow against a
//! self-hosted [headscale](https://github.com/juanfont/headscale) control server — ToS-clean,
//! never touching production Tailscale.
//!
//! ## Why this is safe for offline CI
//!
//! This test is BOTH `#[ignore]` (so `cargo test` / CI's `cargo test --all-targets` compiles it but
//! never runs it) AND env-gated: it only does anything when `TAILNETD_HS_URL` and
//! `TAILNETD_HS_AUTHKEY` are set (by someone who has stood up the compose stack in
//! `test-support/headscale/`). With those vars absent it early-returns with an explanation, so even
//! `cargo test -- --ignored` (which would un-skip the `#[ignore]`) makes no network call and cannot
//! fail. The default `cargo test` regime stays fully offline.
//!
//! The one place it runs is CI's `headscale e2e` job (`.github/workflows/ci.yml`), the smoke test
//! for every pull request: it starts the compose stack, mints the pre-auth key inside the job, runs
//! this file with `--ignored`, and fails the build on a failure or a skip.
//!
//! ## Running it (the full local loop is in `docs/development.md`)
//!
//! ```bash
//! export TS_RS_EXPERIMENT=this_is_unstable_software
//!
//! # 1. Start the self-hosted control server.
//! docker compose -f test-support/headscale/docker-compose.yml up -d
//!
//! # 2. Mint a user + a reusable pre-auth key. In 0.28.0 `preauthkeys --user` is the numeric user
//! #    ID (not the name), so resolve it from `users list` first.
//! docker compose -f test-support/headscale/docker-compose.yml exec headscale \
//!     headscale users create test
//! HS_UID=$(docker compose -f test-support/headscale/docker-compose.yml exec -T headscale \
//!     headscale users list -o json | python3 -c "import sys,json; print(next(u['id'] for u in json.load(sys.stdin) if u['name']=='test'))")
//! KEY=$(docker compose -f test-support/headscale/docker-compose.yml exec -T headscale \
//!     headscale preauthkeys create --user "$HS_UID" --reusable --expiration 24h)
//!
//! # 3. Point the test at it and run the (otherwise-ignored) e2e.
//! export TAILNETD_HS_URL=http://localhost:8080
//! export TAILNETD_HS_AUTHKEY="$KEY"
//! # Three tests also need an API key, to rename a node, to end its login and to approve a new one:
//! export TAILNETD_HS_APIKEY=$(docker compose -f test-support/headscale/docker-compose.yml exec -T \
//!     headscale headscale apikeys create --expiration 2h)
//! cargo test --test headscale_e2e -- --ignored --nocapture
//! ```
//!
//! Tokens come from the environment only — none are ever read from or written to a committed file.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tailscaled_rs::ipn::alwayson::Actor;
use tailscaled_rs::ipn::{Backend, SetOptions, drive_set, drive_up};
use tailscaled_rs::localapi::StatusReport;
use tokio::sync::Mutex;

/// Per-process-unique counter so a re-run never collides on a temp path.
static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// A unique temp state directory for one run (`/tmp/tailnetd-hs-e2e-<pid>-<n>`).
fn unique_state_dir() -> PathBuf {
    let n = UNIQUE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("tailnetd-hs-e2e-{}-{}", std::process::id(), n))
}

/// Bring up a second node, for the tests that need a peer: the engine refuses a ping to an address
/// that no peer has, as Go does (`wgengine/userspace.go:1284`). Returns it with its address and state
/// directory.
async fn join_peer(hs_url: &str, hs_authkey: &str, hostname: &str) -> (Backend, String, PathBuf) {
    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir of the peer");
    let mut peer = Backend::load(&state_dir).await.expect("Backend::load");
    peer.up(
        Some(secrecy::SecretString::from(hs_authkey.to_string())),
        tailscaled_rs::ipn::UpOptions {
            hostname: Some(hostname.to_string()),
            control_url: Some(hs_url.to_string()),
            ..Default::default()
        },
    )
    .await
    .unwrap_or_else(|e| panic!("up() of the peer against headscale {hs_url} failed: {e:?}"));
    let settled = {
        let peer = &peer;
        wait_until(
            RUNNING_WAIT,
            move || peer.status(),
            |r| r.state == "Running" && r.self_ipv4.is_some(),
        )
        .await
    };
    let ip = settled
        .ok()
        .and_then(|r| r.self_ipv4)
        .expect("the peer must reach Running with an address");
    (peer, ip, state_dir)
}

/// Real end-to-end against a self-hosted Headscale control server.
///
/// `#[ignore]` keeps it out of the default `cargo test` run; the env gate below additionally makes
/// it a clean *skip* (not a failure) when the control server / key are not provided — so it is inert
/// under `cargo test -- --ignored` too, and only truly executes when an operator has set both vars.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see docs/development.md"]
async fn headscale_join_netmap_down() {
    // Env gate: both the control URL and a pre-auth key must be present, or we skip cleanly.
    let (hs_url, hs_authkey) = match (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
    ) {
        (Ok(url), Ok(key)) if !url.is_empty() && !key.is_empty() => (url, key),
        _ => {
            eprintln!(
                "SKIP headscale_join_netmap_down: set TAILNETD_HS_URL and TAILNETD_HS_AUTHKEY to \
                 run this. Bring up the control server with \
                 `docker compose -f test-support/headscale/docker-compose.yml up -d`, then create a \
                 user + reusable pre-auth key and export the two env vars. The exact commands \
                 (headscale 0.28's `--user` takes a numeric id) are in docs/development.md and \
                 test-support/headscale/README.md."
            );
            return;
        }
    };

    // The engine refuses to operate without this acknowledgement; surface it as a clear failure
    // rather than a confusing engine-internal error if the operator forgot to export it.
    assert!(
        std::env::var("TS_RS_EXPERIMENT").as_deref() == Ok("this_is_unstable_software"),
        "the engine requires TS_RS_EXPERIMENT=this_is_unstable_software; export it before running \
         this test (see docs/development.md)"
    );

    // Fresh, isolated state dir so the run starts from no prefs / no node key.
    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("create temp state dir");

    let mut backend = Backend::load(&state_dir)
        .await
        .expect("Backend::load (offline file read) must succeed");

    // Bring the node up, pointing it at the self-hosted control server. Passing `control_url`
    // through `up` persists it into `prefs.control_url`, which is the highest-precedence control
    // source in `Backend::build_config` (prefs > TS_CONTROL_URL > engine default) — so this drives
    // the daemon's real custom-control-server path end-to-end. The auth key is wrapped in a
    // `SecretString` (zeroized on drop, never logged), exactly as the daemon does.
    let authkey = secrecy::SecretString::from(hs_authkey);
    backend
        .up(
            Some(authkey),
            tailscaled_rs::ipn::UpOptions {
                hostname: Some("tailscaled-rs-hs-e2e".to_string()),
                control_url: Some(hs_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up() against headscale {hs_url} failed: {e:?}"));

    // Poll status until the netmap arrives and the node is Running with a self address. A real
    // register + first map poll against headscale typically settles within a few seconds; give it a
    // bounded window so a wedged join fails the test instead of hanging forever.
    //
    // IMPORTANT: wait for the self ADDRESS, not merely for `state == "Running"`. The daemon publishes
    // `Running` the instant the netmap stream attaches, but the self-node address is filled on the
    // *next* status poll (documented in `Backend::status`: "On timeout we report Running with no
    // addresses yet — the next poll fills them"). Breaking on the first `Running` therefore races that
    // fill window and can capture `self_ipv4 == None` even though the node is healthy. So we keep
    // polling until the address is present (the true "netmap arrived" signal), recording `last_state`
    // for the failure message either way.
    // Settle condition: Running AND the self address has landed in the netmap projection. Each
    // status() call shares the 60 s deadline, so a call that hangs fails the test instead of the job.
    let settled = {
        let backend = &backend;
        wait_until(
            RUNNING_WAIT,
            move || backend.status(),
            |r| r.state == "Running" && r.self_ipv4.is_some(),
        )
        .await
    };
    let last_state = last_state(&settled);

    // Capture the assertion outcome but ALWAYS tear the node down + clean up before asserting, so a
    // failure can't leave a registered node or a temp dir behind.
    let reached_running = last_state == "Running";
    let self_addr = settled.ok().and_then(|r| r.self_ipv4);

    backend
        .down(Actor::Operator { reason: None })
        .await
        .expect("down() should succeed");
    backend.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    assert!(
        reached_running,
        "node never reached Running against headscale {hs_url} within 60s (last state: {last_state})"
    );
    let addr = self_addr.expect("a Running node must report a self tailnet IPv4");
    // Headscale hands out addresses from the canonical Tailscale CGNAT range (100.64.0.0/10, per
    // the prefixes in test-support/headscale/config.yaml); a bare sanity check that we got a real
    // dotted-quad self address, not an empty/placeholder string.
    assert!(
        addr.parse::<std::net::Ipv4Addr>().is_ok(),
        "self address {addr:?} should be a valid IPv4 from the tailnet pool"
    );
}

/// Live `debug capture` test: bring a node up against headscale, capture the dataplane to a temp pcap
/// for a couple seconds while driving self-loopback traffic, then assert the file is a valid pcap (the
/// classic LE magic `0xA1B2C3D4`) larger than the 24-byte global header (i.e. ≥1 record was written).
/// Same `#[ignore]` + env gate as the join test — compiles in CI, runs only against a real tailnet.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see docs/development.md"]
async fn headscale_debug_capture_writes_pcap() {
    let (hs_url, hs_authkey) = match (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
    ) {
        (Ok(u), Ok(k)) if !u.is_empty() && !k.is_empty() => (u, k),
        _ => {
            eprintln!(
                "SKIP headscale_debug_capture_writes_pcap: set TAILNETD_HS_URL and \
                 TAILNETD_HS_AUTHKEY to run it (see docs/development.md)"
            );
            return;
        }
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!("SKIP headscale_debug_capture_writes_pcap: export TS_RS_EXPERIMENT");
        return;
    }

    let (mut peer, peer_ip, peer_dir) =
        join_peer(&hs_url, &hs_authkey, "tailscaled-rs-hs-capture-peer").await;
    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir");
    let mut backend = Backend::load(&state_dir).await.expect("Backend::load");

    let authkey = secrecy::SecretString::from(hs_authkey);
    backend
        .up(
            Some(authkey),
            tailscaled_rs::ipn::UpOptions {
                hostname: Some("tailscaled-rs-hs-capture".to_string()),
                control_url: Some(hs_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up() against headscale {hs_url} failed: {e:?}"));

    // Wait for Running AND the self address (the datapath is only truly live once the netmap has
    // arrived — `Running` is published a beat earlier; see the note in the join test).
    let settled = {
        let backend = &backend;
        wait_until(
            RUNNING_WAIT,
            move || backend.status(),
            |r| r.state == "Running" && r.self_ipv4.is_some(),
        )
        .await
    };
    let settled = settled_or_reason(settled);
    let running = settled.is_ok();
    let wait_failure = settled.err().unwrap_or_default();

    // Capture to a temp pcap for ~4s. The engine writes the 24-byte global header on start. A freshly
    // joined node has almost no traffic of its own, so the test connects to the second node during the
    // capture. The connection may fail: its SYN has passed the capture by then. A ping does not work
    // here: its packets go in below the capture, as in Go (`InjectOutbound`, `net/tstun/wrap.go`).
    let pcap = state_dir.join("capture.pcap");
    let outcome = if running {
        if let Some(dev) = backend.device_handle() {
            // Spawn the capture, then connect during the window so the dataplane carries packets.
            let dev_cap = std::sync::Arc::clone(&dev);
            let pcap_path = pcap.to_str().unwrap().to_string();
            let cap_handle = tokio::spawn(async move {
                let hung_up = std::future::pending();
                tailscaled_rs::ipn::Backend::debug_capture(dev_cap, &pcap_path, 4, hung_up)
                    .await
                    .expect("a reply, as nobody hangs up")
            });
            // Let the capture install its hook, then send.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let peer = std::net::SocketAddr::new(peer_ip.parse().expect("an address"), 9);
            for _ in 0..3 {
                let _ =
                    tokio::time::timeout(Duration::from_millis(800), dev.tcp_connect(peer)).await;
            }
            cap_handle
                .await
                .unwrap_or(tailscaled_rs::localapi::Response::Error {
                    message: "capture task panicked".into(),
                })
        } else {
            tailscaled_rs::localapi::Response::Error {
                message: "no device handle".into(),
            }
        }
    } else {
        tailscaled_rs::localapi::Response::Error {
            message: "never reached Running".into(),
        }
    };

    // Read the file back BEFORE teardown.
    let bytes = tokio::fs::read(&pcap).await.unwrap_or_default();

    backend
        .down(Actor::Operator { reason: None })
        .await
        .expect("down()");
    backend.shutdown().await;
    peer.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    let _ = tokio::fs::remove_dir_all(&peer_dir).await;

    assert!(
        running,
        "node never reached Running against headscale {hs_url} ({wait_failure})"
    );
    assert!(
        matches!(outcome, tailscaled_rs::localapi::Response::Ok { .. }),
        "debug_capture should succeed on a Running node, got {outcome:?}"
    );
    // Classic pcap global header is 24 bytes starting with the LE magic 0xA1B2C3D4.
    assert!(
        bytes.len() >= 24,
        "pcap must contain at least the 24-byte global header, got {} bytes",
        bytes.len()
    );
    assert_eq!(
        &bytes[0..4],
        &[0xD4, 0xC3, 0xB2, 0xA1],
        "pcap must start with the classic little-endian magic 0xA1B2C3D4"
    );
    assert!(
        bytes.len() > 24,
        "expected at least one captured record beyond the global header (got exactly the header)"
    );
}

/// Live `rebind` test (what the link-change monitor calls on a host network-path change): bring a
/// node up against headscale, call `Device::rebind()` directly, and assert it returns Ok and the
/// node stays Running — rebind must be non-disruptive (magicsock re-binds its sockets without
/// tearing down the registration). Same `#[ignore]` + env gate as the join test.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see docs/development.md"]
async fn headscale_rebind_is_non_disruptive() {
    let (hs_url, hs_authkey) = match (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
    ) {
        (Ok(u), Ok(k)) if !u.is_empty() && !k.is_empty() => (u, k),
        _ => {
            eprintln!(
                "SKIP headscale_rebind_is_non_disruptive: set TAILNETD_HS_URL and \
                 TAILNETD_HS_AUTHKEY to run it (see docs/development.md)"
            );
            return;
        }
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!("SKIP headscale_rebind_is_non_disruptive: export TS_RS_EXPERIMENT");
        return;
    }

    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir");
    let mut backend = Backend::load(&state_dir).await.expect("Backend::load");

    backend
        .up(
            Some(secrecy::SecretString::from(hs_authkey)),
            tailscaled_rs::ipn::UpOptions {
                hostname: Some("tailscaled-rs-hs-rebind".to_string()),
                control_url: Some(hs_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up() against headscale {hs_url} failed: {e:?}"));

    // Wait for Running.
    let running = is_running(&backend, RUNNING_WAIT).await;

    // Call rebind (what the link monitor does on a network change) and check it's non-disruptive.
    let rebind_ok = if running.is_ok() {
        match backend.device_handle() {
            Some(dev) => dev.rebind().await.is_ok(),
            None => false,
        }
    } else {
        false
    };
    // The node must remain Running after a rebind (it re-binds sockets, not the registration).
    let still_running = match &running {
        Ok(()) => is_running_now(&backend).await,
        Err(_) => Err("never reached Running".to_string()),
    };

    backend
        .down(Actor::Operator { reason: None })
        .await
        .expect("down()");
    backend.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    if let Err(reason) = &running {
        panic!("node never reached Running against headscale {hs_url} ({reason})");
    }
    assert!(
        rebind_ok,
        "Device::rebind() should return Ok on a Running node"
    );
    if let Err(reason) = &still_running {
        panic!("rebind must be non-disruptive — the node should stay Running afterward ({reason})");
    }
}

/// Live ping teardown test: a `down` while a real probe waits for its answer. The node is
/// registered and pings a peer that has stopped, so no answer comes. `down` must end the probe, shut
/// the engine down and answer the waiting request. Same
/// `#[ignore]` + env gate as the join test.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see docs/development.md"]
async fn headscale_down_during_an_unanswered_ping_stops_the_engine() {
    let (hs_url, hs_authkey) = match (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
    ) {
        (Ok(u), Ok(k)) if !u.is_empty() && !k.is_empty() => (u, k),
        _ => {
            eprintln!(
                "SKIP headscale_down_during_an_unanswered_ping_stops_the_engine: set \
                 TAILNETD_HS_URL and TAILNETD_HS_AUTHKEY to run it (see docs/development.md)"
            );
            return;
        }
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!(
            "SKIP headscale_down_during_an_unanswered_ping_stops_the_engine: export \
             TS_RS_EXPERIMENT"
        );
        return;
    }

    let (mut peer, peer_ip, peer_dir) =
        join_peer(&hs_url, &hs_authkey, "tailscaled-rs-hs-ping-down-peer").await;
    peer.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&peer_dir).await;
    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir");
    let mut backend = Backend::load(&state_dir).await.expect("Backend::load");
    backend
        .up(
            Some(secrecy::SecretString::from(hs_authkey)),
            tailscaled_rs::ipn::UpOptions {
                hostname: Some("tailscaled-rs-hs-ping-down".to_string()),
                control_url: Some(hs_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up() against headscale {hs_url} failed: {e:?}"));
    let settled = {
        let backend = &backend;
        wait_until(
            RUNNING_WAIT,
            move || backend.status(),
            |r| r.state == "Running" && r.self_ipv4.is_some(),
        )
        .await
    };

    let ping = tokio::spawn(backend.start_ping(&peer_ip, Some(3_600_000), None, 0, true));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let waiting = !ping.is_finished();
    let engine = backend
        .device_handle()
        .as_ref()
        .map(std::sync::Arc::downgrade);
    backend
        .down(Actor::Operator { reason: None })
        .await
        .expect("down()");
    let engine_gone = engine.is_some_and(|dev| dev.upgrade().is_none());
    let reply = tokio::time::timeout(Duration::from_secs(5), ping).await;
    backend.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    if let Err(e) = settled {
        panic!("node never reached Running with an address against headscale {hs_url}: {e:?}");
    }
    assert!(waiting, "the probe must still wait for its answer");
    assert!(engine_gone, "down must stop the engine despite the probe");
    let reply = reply
        .expect("down must end the waiting ping")
        .expect("ping task");
    assert!(
        matches!(&reply, tailscaled_rs::localapi::Response::Error { message }
            if message.contains("stopped before an answer arrived")),
        "{reply:?}"
    );
}

/// Live `set` test (the live-vs-rebuild reconcile dispatch): bring a node up against headscale, then
/// drive two `set`s and assert each takes the right reconcile path against the *real* engine:
///
/// 1. **Live-applicable pref** (`--hostname`): `drive_set` applies it through the engine's runtime
///    setter (`set_hostname`) with NO reconnect, so the node must STAY Running with the SAME tailnet
///    IP — the registration is never torn down. (This is the path manually proven on a Mac Mini:
///    hostname changes live, IP unchanged, node stays Running.)
/// 2. **Rebuild-only pref** (`shields_up`, the immutable `Config.block_incoming`): it has no live
///    setter, so `set` rebuilds the device (a brief reconnect) and the node must RECONVERGE to
///    Running. We assert reconvergence (poll back to Running), not IP-stability, because a rebuild
///    re-registers (headscale may re-issue from the pool); the contract is "stays up", not "same IP".
///
/// This exercises `Backend::begin_set`'s `SetAction::{Live,Rebuild}` decision end-to-end against a
/// live netmap — the dispatch that unit tests can only check in isolation. Same `#[ignore]` + env
/// gate as the join test — compiles in CI, runs only against a real tailnet.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see docs/development.md"]
async fn headscale_set_live_vs_rebuild_dispatch() {
    let (hs_url, hs_authkey) = match (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
    ) {
        (Ok(u), Ok(k)) if !u.is_empty() && !k.is_empty() => (u, k),
        _ => {
            eprintln!(
                "SKIP headscale_set_live_vs_rebuild_dispatch: set TAILNETD_HS_URL and \
                 TAILNETD_HS_AUTHKEY to run it (see docs/development.md)"
            );
            return;
        }
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!("SKIP headscale_set_live_vs_rebuild_dispatch: export TS_RS_EXPERIMENT");
        return;
    }

    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir");
    let mut backend = Backend::load(&state_dir).await.expect("Backend::load");

    backend
        .up(
            Some(secrecy::SecretString::from(hs_authkey)),
            tailscaled_rs::ipn::UpOptions {
                hostname: Some("tailscaled-rs-hs-set".to_string()),
                control_url: Some(hs_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up() against headscale {hs_url} failed: {e:?}"));

    // Wait for the initial Running + capture the tailnet IP the live `set` must preserve.
    let settled = {
        let backend = &backend;
        wait_until(
            RUNNING_WAIT,
            move || backend.status(),
            |r| r.state == "Running",
        )
        .await
    };
    let settled = settled_or_reason(settled);
    let running = settled.is_ok();
    let ip_before = settled.as_ref().ok().and_then(|r| r.self_ipv4.clone());
    let wait_failure = settled.err().unwrap_or_default();

    let backend = Arc::new(Mutex::new(backend));

    // 1. LIVE pref: change the hostname. `set` applies it via the engine's `set_hostname` with no
    //    reconnect, so the node stays Running and the tailnet IP is unchanged.
    let live_set_ok = if running {
        drive_set(
            &backend,
            SetOptions {
                hostname: Some("tailscaled-rs-hs-set-live".to_string()),
                ..Default::default()
            },
        )
        .await
        .is_ok()
    } else {
        false
    };
    // Read state immediately after the live set — it must NOT have reconnected, so it is Running now
    // (no reconvergence window) and reports the same IP.
    let after_live = {
        let backend = &*backend.lock().await;
        settled_or_reason(wait_until(STATUS_CALL, move || backend.status(), |_| true).await)
    };
    let after_live_state = match &after_live {
        Ok(r) => format!("state: {}", r.state),
        Err(reason) => reason.clone(),
    };
    let live_still_running = live_set_ok && after_live.as_ref().is_ok_and(|r| r.state == "Running");
    let ip_after_live = after_live.ok().and_then(|r| r.self_ipv4);

    // 2. REBUILD-only pref: shields_up has no live setter, so `set` rebuilds (brief reconnect). The
    //    node must reconverge to Running. Drive the set, then poll back to Running.
    let rebuild_set_ok = if live_still_running {
        drive_set(
            &backend,
            SetOptions {
                shields_up: Some(true),
                ..Default::default()
            },
        )
        .await
        .is_ok()
    } else {
        false
    };
    let rebuild_reconverged = if rebuild_set_ok {
        is_running(&*backend.lock().await, RUNNING_WAIT).await
    } else {
        Err("the rebuild-only set did not run".to_string())
    };

    // ALWAYS tear down + clean up before asserting, so a failure can't leave a registered node behind.
    let mut backend = backend.lock().await;
    backend
        .down(Actor::Operator { reason: None })
        .await
        .expect("down()");
    backend.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    assert!(
        running,
        "node never reached Running against headscale {hs_url} ({wait_failure})"
    );
    assert!(live_set_ok, "live `set --hostname` should return Ok");
    assert!(
        live_still_running,
        "a live (hostname) `set` must NOT reconnect — the node must stay Running immediately after \
         ({after_live_state})"
    );
    // The live path never re-registers, so the self IP must be byte-for-byte unchanged.
    assert_eq!(
        ip_after_live, ip_before,
        "a live `set` must leave the tailnet IP unchanged (no reconnect), before={ip_before:?} \
         after={ip_after_live:?}"
    );
    assert!(
        rebuild_set_ok,
        "rebuild-only `set shields_up` should return Ok"
    );
    if let Err(reason) = &rebuild_reconverged {
        panic!(
            "a rebuild-only (shields_up) `set` must reconverge the node back to Running after the \
             brief reconnect ({reason})"
        );
    }
}

/// Live read-only-diagnostics test: bring a node up against headscale, then exercise the read-only
/// diagnostic surface against the REAL running node + netmap — `dns status`, `netcheck`, `syspolicy
/// list`, and `status` (the data behind `tnet ip`). This is the live counterpart to the unit tests:
/// it proves each diagnostic returns a well-shaped, non-error response when driven against a real
/// engine (not just that the wire types round-trip). Same `#[ignore]` + env gate as the join test.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY; see docs/development.md"]
async fn headscale_readonly_diagnostics_on_running_node() {
    let (hs_url, hs_authkey) = match (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
    ) {
        (Ok(u), Ok(k)) if !u.is_empty() && !k.is_empty() => (u, k),
        _ => {
            eprintln!(
                "SKIP headscale_readonly_diagnostics_on_running_node: set TAILNETD_HS_URL and \
                 TAILNETD_HS_AUTHKEY to run it (see docs/development.md)"
            );
            return;
        }
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!("SKIP headscale_readonly_diagnostics_on_running_node: export TS_RS_EXPERIMENT");
        return;
    }

    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("state dir");
    let mut backend = Backend::load(&state_dir).await.expect("Backend::load");

    let authkey = secrecy::SecretString::from(hs_authkey);
    backend
        .up(
            Some(authkey),
            tailscaled_rs::ipn::UpOptions {
                hostname: Some("tailscaled-rs-hs-diag".to_string()),
                control_url: Some(hs_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up() against headscale {hs_url} failed: {e:?}"));

    // Wait for Running + the self address (the netmap-arrived signal — see the join test note).
    let settled = {
        let backend = &backend;
        settled_or_reason(
            wait_until(
                RUNNING_WAIT,
                move || backend.status(),
                |r| r.state == "Running" && r.self_ipv4.is_some(),
            )
            .await,
        )
    };
    let self_ipv4 = settled.as_ref().ok().and_then(|r| r.self_ipv4.clone());
    let wait_failure = settled.err().unwrap_or_default();

    // Drive each read-only diagnostic against the live node. Capture outcomes, then ALWAYS tear down
    // before asserting (so a failure can't leak a registered node or temp dir).
    // A node that never reached Running skips the diagnostics: they call the same engine that just
    // failed to answer `status()`, and they have no deadline of their own.
    use tailscaled_rs::localapi::Response;
    let device = backend.device_handle().filter(|_| self_ipv4.is_some());
    let dns = match &device {
        Some(dev) => Some(Backend::dns_status(dev).await),
        None => None,
    };
    let netcheck = match &device {
        Some(dev) => Some(Backend::netcheck(dev, Default::default()).await),
        None => None,
    };
    drop(device);
    // syspolicy is node-up-independent (static, no device) — exercise it on the running node anyway.
    let policy = Backend::syspolicy_list();
    // `tnet ip` reads the same self address we already polled.
    let ip = self_ipv4.clone();

    backend
        .down(Actor::Operator { reason: None })
        .await
        .expect("down()");
    backend.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    // `ip`: a Running node must have a self tailnet IPv4 from the pool. Checked first, so a node that
    // never converged fails here rather than on the skipped diagnostics.
    let ip = ip.unwrap_or_else(|| {
        panic!(
            "a Running node must report a self tailnet IPv4 (the data behind `tnet ip`) \
             ({wait_failure})"
        )
    });
    assert!(
        ip.parse::<std::net::Ipv4Addr>().is_ok(),
        "self address {ip:?} should be a valid IPv4 from the tailnet pool"
    );
    // `dns status`: a Running node must answer with a DnsStatus report (not an Error / not down).
    assert!(
        matches!(dns, Some(Response::DnsStatus(_))),
        "dns status on a Running node should return a DnsStatus report, got {dns:?}"
    );
    // `netcheck`: a Running node must answer with a Netcheck report (DERP-region latency view).
    assert!(
        matches!(netcheck, Some(Response::Netcheck(_))),
        "netcheck on a Running node should return a Netcheck report, got {netcheck:?}"
    );
    // `syspolicy list`: always a Policy report; on this (Linux) host it is empty (no store).
    match policy {
        Response::Policy(ref p) => assert!(
            p.settings.is_empty(),
            "no policy store is registered on this platform; settings must be empty, got {:?}",
            p.settings
        ),
        other => panic!("syspolicy list should return a Policy report, got {other:?}"),
    }
}

/// A node whose login ends stays logged out, as in Go, also if it registered with an auth key: an admin
/// expired it, or its login ran out. Headscale takes a one-time key again from the node that used it.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY/TAILNETD_HS_APIKEY; see docs/development.md"]
async fn headscale_expired_node_stays_logged_out() {
    let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(hs_url), Some(reusable), Some(api_key)) = (
        var("TAILNETD_HS_URL"),
        var("TAILNETD_HS_AUTHKEY"),
        var("TAILNETD_HS_APIKEY"),
    ) else {
        eprintln!(
            "SKIP headscale_expired_node_stays_logged_out: set TAILNETD_HS_URL, TAILNETD_HS_AUTHKEY \
             and TAILNETD_HS_APIKEY; see test-support/headscale/README.md."
        );
        return;
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!("SKIP headscale_expired_node_stays_logged_out: export TS_RS_EXPERIMENT");
        return;
    }
    let api = HeadscaleApi {
        url: format!("{}/api/v1", hs_url.trim_end_matches('/')),
        auth: format!("Bearer {api_key}"),
    };
    let one_time = api.one_time_key().await;
    let soon = Duration::from_secs(10);
    let (by_admin, one_time, by_date) = tokio::join!(
        expired_node_stays_logged_out("admin", &hs_url, &reusable, &api, Duration::ZERO),
        expired_node_stays_logged_out("once", &hs_url, &one_time, &api, Duration::ZERO),
        expired_node_stays_logged_out("date", &hs_url, &reusable, &api, soon),
    );
    for (case, outcome) in [
        ("reusable key, expired by an admin", by_admin),
        ("one-time key, expired by an admin", one_time),
        ("reusable key, the login ran out", by_date),
    ] {
        outcome.unwrap_or_else(|why| panic!("{case}: {why}"));
    }
}

/// Connect a node with `auth_key`, end its login `after` that time, and watch it for 10 seconds.
async fn expired_node_stays_logged_out(
    case: &str,
    hs_url: &str,
    auth_key: &str,
    api: &HeadscaleApi,
    after: Duration,
) -> Result<(), String> {
    let hostname = format!("tsd-expired-{case}-{}", std::process::id());
    let (mut node, address, state_dir) = join_peer(hs_url, auth_key, &hostname).await;
    let outcome = async {
        let end = tokio::time::Instant::now() + after;
        api.expire(&address, after).await;
        let node = &node;
        while end.saturating_duration_since(tokio::time::Instant::now()) > Duration::from_secs(1) {
            let state = node.status().await.state;
            if state != "Running" {
                return Err(format!("the node went to {state} before its login ran out"));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let expired = |r: &StatusReport| r.state == "NeedsLogin";
        settled_or_reason(wait_until(RUNNING_WAIT, move || node.status(), expired).await)
            .map_err(|why| format!("the node did not notice that its login ended ({why})"))?;
        // A login of its own takes about a second.
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let state = node.status().await.state;
            if state != "NeedsLogin" {
                return Err(format!("the node went on to {state} by itself"));
            }
        }
        Ok(())
    }
    .await;
    node.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    outcome
}

/// An expired node logs in again with `tnet up`, and stays the same node with the same address: with a
/// login link, with a link after `--force-reauth`, and with an auth key. `--force-reauth` with a one-time
/// auth key does the same, also for a node whose login is good.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY/TAILNETD_HS_APIKEY; see docs/development.md"]
async fn headscale_expired_node_logs_in_again() {
    let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (Some(hs_url), Some(auth_key), Some(api_key)) = (
        var("TAILNETD_HS_URL"),
        var("TAILNETD_HS_AUTHKEY"),
        var("TAILNETD_HS_APIKEY"),
    ) else {
        eprintln!(
            "SKIP headscale_expired_node_logs_in_again: set TAILNETD_HS_URL, TAILNETD_HS_AUTHKEY \
             and TAILNETD_HS_APIKEY; see test-support/headscale/README.md."
        );
        return;
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!("SKIP headscale_expired_node_logs_in_again: export TS_RS_EXPERIMENT");
        return;
    }
    let api = HeadscaleApi {
        url: format!("{}/api/v1", hs_url.trim_end_matches('/')),
        auth: format!("Bearer {api_key}"),
    };
    let (once, once2) = (api.one_time_key().await, api.one_time_key().await);
    let (link, forced, key, forced_key, valid) = tokio::join!(
        node_logs_in_again("link", &hs_url, &auth_key, &api, true, false, None),
        node_logs_in_again("force", &hs_url, &auth_key, &api, true, true, None),
        node_logs_in_again(
            "key",
            &hs_url,
            &auth_key,
            &api,
            true,
            false,
            Some(&auth_key)
        ),
        node_logs_in_again("both", &hs_url, &auth_key, &api, true, true, Some(&once)),
        node_logs_in_again("valid", &hs_url, &auth_key, &api, false, true, Some(&once2)),
    );
    let failed: Vec<_> = [
        ("up", link),
        ("up --force-reauth", forced),
        ("up --auth-key", key),
        ("up --force-reauth --auth-key", forced_key),
        ("up --force-reauth --auth-key with a good login", valid),
    ]
    .into_iter()
    .filter_map(|(way, outcome)| outcome.err().map(|why| format!("{way}: {why}")))
    .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

async fn node_logs_in_again(
    case: &str,
    hs_url: &str,
    auth_key: &str,
    api: &HeadscaleApi,
    expire: bool,
    force_reauth: bool,
    new_key: Option<&str>,
) -> Result<(), String> {
    let hostname = format!("tsd-again-{case}-{}", std::process::id());
    let (node, address, state_dir) = join_peer(hs_url, auth_key, &hostname).await;
    let (id, old_key) = api.node(&address).await;
    let node = Arc::new(Mutex::new(node));
    let status = || {
        let node = node.clone();
        async move { node.lock().await.status().await }
    };
    let outcome = async {
        if expire {
            api.expire(&address, Duration::ZERO).await;
            let expired = |r: &StatusReport| r.state == "NeedsLogin";
            settled_or_reason(wait_until(RUNNING_WAIT, status, expired).await)?;
        }
        let up = tailscaled_rs::ipn::UpOptions {
            force_reauth,
            ..Default::default()
        };
        let key = new_key.map(|k| secrecy::SecretString::from(k.to_string()));
        let up = drive_up(&node, key, None, up).await;
        up.map_err(|e| format!("{e:#}"))?;
        if new_key.is_none() {
            let asks = |r: &StatusReport| r.auth_url.is_some();
            let asked = settled_or_reason(wait_until(RUNNING_WAIT, status, asks).await)
                .map_err(|why| format!("no login link: {why}"))?;
            api.approve(&asked.auth_url.unwrap()).await;
        }
        let runs = |r: &StatusReport| r.state == "Running" && r.self_ipv4.is_some();
        let again = settled_or_reason(wait_until(RUNNING_WAIT, status, runs).await)?;
        let now = again.self_ipv4.unwrap();
        let (now_id, new_key) = api.node(&now).await;
        if (&now_id, &now) != (&id, &address) {
            return Err(format!(
                "was node {id} at {address}, and is {now_id} at {now}"
            ));
        }
        if force_reauth && new_key == old_key {
            return Err("the node still has its old key".to_string());
        }
        Ok(())
    }
    .await;
    node.lock().await.shutdown().await;
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    outcome
}

/// Headscale's REST API. A call that fails ends the test.
#[derive(Clone)]
struct HeadscaleApi {
    url: String,
    auth: String,
}

impl HeadscaleApi {
    /// `GET` without a body, `POST` with one.
    async fn call(&self, path: &str, body: Option<serde_json::Value>) -> serde_json::Value {
        let (api, url) = (self.clone(), format!("{}/{path}", self.url));
        let answer = tokio::task::spawn_blocking(move || {
            let agent = tailscaled_rs::httpclient::agent();
            let answer = match body {
                Some(body) => agent
                    .post(&url)
                    .header("Authorization", &api.auth)
                    .send(body.to_string()),
                None => agent.get(&url).header("Authorization", &api.auth).call(),
            };
            let mut answer = answer.unwrap_or_else(|e| panic!("{url}: {e}"));
            answer.body_mut().read_to_string().unwrap()
        });
        serde_json::from_str(&answer.await.unwrap()).unwrap()
    }

    async fn one_time_key(&self) -> String {
        let users = self.call("user", None).await;
        let key = serde_json::json!({
            "user": users["users"][0]["id"],
            "expiration": chrono::Utc::now() + Duration::from_secs(3600),
        });
        let key = self.call("preauthkey", Some(key)).await;
        assert_eq!(key["preAuthKey"]["reusable"], false, "{key}");
        key["preAuthKey"]["key"].as_str().unwrap().to_string()
    }

    /// The id and the node key of the node with this tailnet address.
    async fn node(&self, address: &str) -> (String, String) {
        let list = self.call("node", None).await;
        let has_address = |n: &&serde_json::Value| {
            let addresses = n["ipAddresses"].as_array();
            addresses.is_some_and(|a| a.iter().any(|ip| ip == address))
        };
        let node = list["nodes"].as_array().unwrap().iter().find(has_address);
        let field = |name: &str| node.unwrap()[name].as_str().unwrap().to_string();
        (field("id"), field("nodeKey"))
    }

    /// Approve the login at this link.
    async fn approve(&self, link: &str) {
        let users = self.call("user", None).await;
        let user = users["users"][0]["name"].as_str().unwrap();
        let key = link.rsplit('/').next().unwrap();
        let path = format!("node/register?user={user}&key={key}");
        self.call(&path, Some(serde_json::json!({}))).await;
    }

    /// End the login of the node with this tailnet address `after` that time.
    async fn expire(&self, address: &str, after: Duration) {
        let (id, _) = self.node(address).await;
        let at = chrono::Utc::now() + after;
        let at = at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let path = format!("node/{id}/expire?expiry={at}");
        self.call(&path, Some(serde_json::json!({}))).await;
    }
}

/// A netmap update that changes only this node reaches a bus watcher, as Go's `SelfChange` does.
///
/// Go sends `Notify.SelfChange` on netmap updates with a valid self node
/// (`ipn/ipnlocal/local.go:2201-2205`, v1.106.0). A watcher can learn about a rename, an address
/// change or a key expiry extension even when no peer changed. The engine ticks the bus on such
/// a change since tailscale-rs #630 (engine ask #46), and the daemon's `stream_notify` attaches
/// the current self node to every `net_map` frame.
///
/// The test renames the node on the control server through Headscale's REST API. A rename changes
/// this node's MagicDNS name and nothing about any peer, so the frame that carries the new name can
/// only come from the self-only tick. Before #630 no frame arrived until some peer changed.
///
/// Same `#[ignore]` + env gate as the join test, plus `TAILNETD_HS_APIKEY`, a Headscale API key
/// (`headscale apikeys create`) for the rename. Run alone, it is red on an engine without #630.
#[tokio::test]
#[ignore = "requires a running headscale (test-support/headscale) + TAILNETD_HS_URL/TAILNETD_HS_AUTHKEY/TAILNETD_HS_APIKEY; see docs/development.md"]
async fn headscale_self_only_change_reaches_a_bus_watcher() {
    use tokio::io::AsyncWriteExt;

    let (hs_url, hs_authkey, hs_apikey) = match (
        std::env::var("TAILNETD_HS_URL"),
        std::env::var("TAILNETD_HS_AUTHKEY"),
        std::env::var("TAILNETD_HS_APIKEY"),
    ) {
        (Ok(url), Ok(key), Ok(api)) if !url.is_empty() && !key.is_empty() && !api.is_empty() => {
            (url, key, api)
        }
        _ => {
            eprintln!(
                "SKIP headscale_self_only_change_reaches_a_bus_watcher: set TAILNETD_HS_URL, \
                 TAILNETD_HS_AUTHKEY and TAILNETD_HS_APIKEY (`headscale apikeys create`) to run \
                 this; see test-support/headscale/README.md."
            );
            return;
        }
    };
    if std::env::var("TS_RS_EXPERIMENT").as_deref() != Ok("this_is_unstable_software") {
        eprintln!("SKIP headscale_self_only_change_reaches_a_bus_watcher: export TS_RS_EXPERIMENT");
        return;
    }

    let state_dir = unique_state_dir();
    let _ = tokio::fs::remove_dir_all(&state_dir).await;
    tokio::fs::create_dir_all(&state_dir)
        .await
        .expect("create temp state dir");
    let backend = std::sync::Arc::new(tokio::sync::Mutex::new(
        Backend::load(&state_dir)
            .await
            .expect("Backend::load (offline file read) must succeed"),
    ));

    let hostname = format!("tsd-self-{}", std::process::id());
    backend
        .lock()
        .await
        .up(
            Some(secrecy::SecretString::from(hs_authkey)),
            tailscaled_rs::ipn::UpOptions {
                hostname: Some(hostname.clone()),
                control_url: Some(hs_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("up() against headscale {hs_url} failed: {e:?}"));

    // Capture the assigned name and address from the same Running status.
    // The deadline also bounds the wait for the lock, not only the status() call.
    let registration = {
        let backend = &backend;
        settled_or_reason(
            wait_until(
                RUNNING_WAIT,
                move || async move { backend.lock().await.status().await },
                |r| r.state == "Running" && r.self_ipv4.is_some() && r.self_name.is_some(),
            )
            .await,
        )
        .map(|r| r.self_ipv4.zip(r.self_name))
    };

    // Serve the LocalAPI on a socket in the state dir and open a bus watcher on it.
    let socket = state_dir.join("tailnetd.sock");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_task = tokio::spawn({
        let socket = socket.clone();
        let backend = std::sync::Arc::clone(&backend);
        async move {
            let _ = tailscaled_rs::server::serve(&socket, backend, async {
                shutdown_rx.await.ok();
            })
            .await;
        }
    });

    let outcome = async {
        let (self_ipv4, assigned) = registration
            .map_err(|reason| {
                format!("the node never reached Running with a self address and name ({reason})")
            })?
            .ok_or("the node never reached Running with a self address and name")?;
        let mut stream = None;
        for _ in 0..200 {
            if let Ok(s) = tokio::net::UnixStream::connect(&socket).await {
                stream = Some(s);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (read_half, mut write_half) =
            stream.ok_or("LocalAPI socket never came up")?.into_split();
        write_half
            .write_all(b"{\"cmd\":\"watch\",\"initial_status\":true,\"peer_changes\":true}\n")
            .await
            .map_err(|e| format!("write watch request: {e}"))?;
        let mut watch = SelfWatcher::new(tokio::io::BufReader::new(read_half));

        // The initial status names the node as it registered. Bound the drain even on a busy stream.
        let first_name = watch
            .drain_initial_self_name(INITIAL_QUIET, INITIAL_DRAIN_BUDGET)
            .await?
            .ok_or("the initial status frame carried no self node")?;
        if !matches_registration(&first_name, &hostname, &assigned) {
            return Err(format!(
                "unexpected initial self name {first_name:?} (requested {hostname:?}, assigned {assigned:?})"
            ));
        }

        // Rename the node on the control server. Headscale finds it by its tailnet address.
        let new_name = format!("tsd-renamed-{}", std::process::id());
        let api = hs_url.trim_end_matches('/').to_string();
        let auth = format!("Bearer {hs_apikey}");
        let renamed = new_name.clone();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let body = tailscaled_rs::httpclient::agent()
                .get(&format!("{api}/api/v1/node"))
                .header("Authorization", &auth)
                .call()
                .map_err(|e| format!("list nodes: {e}"))?
                .body_mut()
                .read_to_string()
                .map_err(|e| format!("read node list: {e}"))?;
            let nodes: serde_json::Value =
                serde_json::from_str(&body).map_err(|e| format!("node list JSON: {e}"))?;
            let id = nodes["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|n| {
                    n["ipAddresses"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|ip| ip.as_str() == Some(&self_ipv4)))
                })
                .and_then(|n| n["id"].as_str())
                .ok_or_else(|| format!("no headscale node holds {self_ipv4}: {body}"))?
                .to_string();
            tailscaled_rs::httpclient::agent()
                .post(&format!("{api}/api/v1/node/{id}/rename/{renamed}"))
                .header("Authorization", &auth)
                .send_empty()
                .map_err(|e| format!("rename node {id}: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("rename task: {e}"))??;

        // The rename alone must reach the watcher, as a frame whose self node has the new name.
        if watch.wait_for_self_name(&new_name, RENAME_WAIT).await? {
            Ok(())
        } else {
            Err(format!(
                "no frame named the node {new_name:?} within {RENAME_WAIT:?} of the rename: a \
                 self-only netmap change did not reach the bus watcher"
            ))
        }
    }
    .await;

    // Always tear down before asserting, so a failure leaves no node up and no temp dir.
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), serve_task).await;
    {
        let mut be = backend.lock().await;
        let _ = be.down(Actor::Operator { reason: None }).await;
        be.shutdown().await;
    }
    let _ = tokio::fs::remove_dir_all(&state_dir).await;

    if let Err(why) = outcome {
        panic!("{why}");
    }
}

// ---- Bounded status polling, shared by the live tests and offline tests ----

/// How long a live test waits for its node to reach a state.
const RUNNING_WAIT: Duration = Duration::from_secs(60);
/// How long one status read after the node is up may take.
const STATUS_CALL: Duration = Duration::from_secs(10);
/// The pause between two status reads.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Polls until `settled` accepts a report or `within` runs out.
///
/// Every call to `poll` shares the one deadline. A call that never answers (a wedged lock or a
/// stuck engine) ends the wait at the deadline, so the test fails with its own message and still
/// tears its node down, instead of hanging until the CI job times out. `Err` carries the last
/// report that did answer, or `None` when no call answered in time.
async fn wait_until<T, F, Fut>(
    within: Duration,
    mut poll: F,
    settled: impl Fn(&T) -> bool,
) -> Result<T, Option<T>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let deadline = tokio::time::Instant::now() + within;
    let mut last = None;
    loop {
        let Ok(report) = tokio::time::timeout_at(deadline, poll()).await else {
            return Err(last);
        };
        if settled(&report) {
            return Ok(report);
        }
        last = Some(report);
        if tokio::time::Instant::now() + POLL_INTERVAL >= deadline {
            return Err(last);
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// The state for a failure message: the last answered state, or why there is none.
fn last_state(outcome: &Result<StatusReport, Option<StatusReport>>) -> String {
    match outcome {
        Ok(r) | Err(Some(r)) => r.state.clone(),
        Err(None) => "no status() call answered before the deadline".to_string(),
    }
}

/// A settled report, or why the wait failed: the last answered state, or that no call answered.
fn settled_or_reason(
    outcome: Result<StatusReport, Option<StatusReport>>,
) -> Result<StatusReport, String> {
    outcome.map_err(|last| format!("last state: {}", last_state(&Err(last))))
}

/// Waits up to `within` for the node to report Running; `Err` says why it did not.
async fn is_running(backend: &Backend, within: Duration) -> Result<(), String> {
    settled_or_reason(wait_until(within, move || backend.status(), |r| r.state == "Running").await)
        .map(|_| ())
}

/// One bounded status read that must answer within `STATUS_CALL` and say Running; `Err` says what
/// it got instead.
async fn is_running_now(backend: &Backend) -> Result<(), String> {
    let report =
        settled_or_reason(wait_until(STATUS_CALL, move || backend.status(), |_| true).await)?;
    if report.state == "Running" {
        Ok(())
    } else {
        Err(format!("state: {}", report.state))
    }
}

/// Offline tests of the bounded poll used by the live tests.
mod bounded_status {
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{POLL_INTERVAL, wait_until};

    #[tokio::test(start_paused = true)]
    async fn a_call_that_never_answers_ends_at_the_deadline() {
        let start = Instant::now();
        let out = wait_until(
            Duration::from_secs(60),
            std::future::pending::<&str>,
            |_| true,
        )
        .await;
        assert_eq!(out, Err(None));
        assert_eq!(start.elapsed(), Duration::from_secs(60));
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_that_hangs_after_answers_keeps_the_last_answer() {
        let start = Instant::now();
        let mut calls = 0;
        let out = wait_until(
            Duration::from_secs(60),
            || {
                calls += 1;
                let hang = calls > 2;
                async move {
                    if hang {
                        std::future::pending::<()>().await;
                    }
                    "Starting"
                }
            },
            |s| *s == "Running",
        )
        .await;
        assert_eq!(out, Err(Some("Starting")));
        assert_eq!(calls, 3);
        assert_eq!(start.elapsed(), Duration::from_secs(60));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_call_cannot_run_past_the_deadline() {
        let start = Instant::now();
        let out = wait_until(
            Duration::from_secs(60),
            || async {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                "Running"
            },
            |s| *s == "Running",
        )
        .await;
        assert_eq!(out, Err(None));
        assert_eq!(start.elapsed(), Duration::from_secs(60));
    }

    #[tokio::test(start_paused = true)]
    async fn a_settled_answer_returns_at_once() {
        let start = Instant::now();
        let mut states = ["NoState", "Starting", "Running"].into_iter();
        let out = wait_until(
            Duration::from_secs(60),
            || std::future::ready(states.next().unwrap_or("Running")),
            |s| *s == "Running",
        )
        .await;
        assert_eq!(out, Ok("Running"));
        assert_eq!(start.elapsed(), POLL_INTERVAL * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn polling_never_sleeps_past_the_deadline() {
        let start = Instant::now();
        let out = wait_until(
            Duration::from_secs(1),
            || std::future::ready("Starting"),
            |s| *s == "Running",
        )
        .await;
        assert_eq!(out, Err(Some("Starting")));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

// ---- The self-only change watcher, shared by the live test and offline tests ----

const INITIAL_QUIET: Duration = Duration::from_secs(3);
const INITIAL_DRAIN_BUDGET: Duration = Duration::from_secs(30);
const RENAME_WAIT: Duration = Duration::from_secs(20);

/// A MagicDNS name (with or without its root dot) or a bare hostname.
fn first_label(name: &str) -> &str {
    name.split('.').next().unwrap_or_default()
}

fn names_node(name: &str, expected: &str) -> bool {
    !expected.is_empty() && first_label(name).eq_ignore_ascii_case(expected)
}

/// A taken hostname can acquire a suffix. Require the exact label reported for this node
/// by the Running status we already fetched. A dash and some text alone prove nothing.
fn matches_registration(name: &str, requested: &str, assigned: &str) -> bool {
    let label = first_label(assigned);
    names_node(name, label)
        && (label.eq_ignore_ascii_case(requested)
            || label.rsplit_once('-').is_some_and(|(base, suffix)| {
                base.eq_ignore_ascii_case(requested)
                    && !suffix.is_empty()
                    && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            }))
}

struct SelfWatcher<R, Now = fn() -> tokio::time::Instant> {
    lines: tokio::io::Lines<R>,
    now: Now,
}

impl<R: tokio::io::AsyncBufRead + Unpin> SelfWatcher<R> {
    fn new(reader: R) -> Self {
        use tokio::io::AsyncBufReadExt;
        Self {
            lines: reader.lines(),
            now: tokio::time::Instant::now,
        }
    }
}

impl<R, Now> SelfWatcher<R, Now>
where
    R: tokio::io::AsyncBufRead + Unpin,
    Now: Fn() -> tokio::time::Instant,
{
    /// No frame by the deadline gives None. A frame without a name gives Some(None).
    /// Go sets SelfChange only for a valid self node (ipn/ipnlocal/local.go:2201-2205).
    async fn next_self_name(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<Option<String>>, String> {
        use std::pin::Pin;
        use std::task::Poll;
        use tailscaled_rs::localapi::Response;

        // Tokio polls the read before its timer, including when both wake together.
        // Check on every poll and discard a line if the read itself crossed the deadline.
        let read = std::future::poll_fn(|cx| {
            if (self.now)() >= deadline {
                return Poll::Ready(None);
            }
            Pin::new(&mut self.lines).poll_next_line(cx).map(Some)
        });
        let Ok(Some(result)) = tokio::time::timeout_at(deadline, read).await else {
            return Ok(None);
        };
        if (self.now)() >= deadline {
            return Ok(None);
        }
        // A lagging watcher can receive a terminal frame followed by EOF
        // (Go ipn/ipnlocal/local.go:4409-4460). Closure is an error even during the drain.
        let line = result
            .map_err(|e| format!("read watch frame: {e}"))?
            .ok_or("the watch stream closed")?;
        match serde_json::from_str::<Response>(&line) {
            // Go seeds a watcher from InitialStatus.Self and sends no initial SelfChange
            // (ipn/backend.go:363-385), so the first frame names the node in initial_status.
            Ok(Response::Notify(view)) => Ok(Some(
                view.self_change
                    .map(|s| s.name)
                    .or_else(|| view.initial_status.and_then(|s| s.self_name))
                    .filter(|name| !name.is_empty()),
            )),
            Ok(_) => Ok(Some(None)),
            Err(e) => Err(format!("watch frame is not a Response ({e}): {line}")),
        }
    }

    /// A busy tailnet may never go quiet. Only the quiet deadline resets on each frame.
    async fn drain_initial_self_name(
        &mut self,
        quiet: Duration,
        budget: Duration,
    ) -> Result<Option<String>, String> {
        let deadline = (self.now)() + budget;
        let mut first_name = None;
        while let Some(name) = self
            .next_self_name(deadline.min((self.now)() + quiet))
            .await?
        {
            first_name = first_name.or(name);
        }
        Ok(first_name)
    }

    async fn wait_for_self_name(
        &mut self,
        expected: &str,
        within: Duration,
    ) -> Result<bool, String> {
        let deadline = (self.now)() + within;
        while let Some(name) = self.next_self_name(deadline).await? {
            if name.is_some_and(|name| names_node(&name, expected)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Offline tests of the same watcher used by the live test.
mod watcher {
    use std::cell::Cell;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader, ReadBuf};
    use tokio::time::Instant;

    use super::{SelfWatcher, matches_registration, names_node};

    fn self_frame(name: &str) -> String {
        format!(
            "{{\"kind\":\"notify\",\"net_map\":[],\"self_change\":{{\"stable_id\":\"nSELF\",\
             \"name\":\"{name}\",\"ipv4\":\"100.64.0.1\",\"ipv6\":\"fd7a:115c:a1e0::1\"}}}}\n"
        )
    }

    #[tokio::test]
    async fn a_genuine_rename_is_found_among_other_frames() {
        let stream = [
            self_frame("tsd-self-7.test.example.com"),
            "{\"kind\":\"ip\",\"ipv4\":\"100.64.0.1\"}\n".to_string(),
            "{\"kind\":\"notify\",\"version\":\"1\"}\n".to_string(),
            self_frame("tsd-renamed-7.test.example.com"),
        ]
        .concat();
        let found = SelfWatcher::new(stream.as_bytes())
            .wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT)
            .await;
        assert_eq!(found, Ok(true));
    }

    #[tokio::test]
    async fn a_prefix_colliding_name_is_not_the_rename() {
        let stream = self_frame("tsd-renamed-77.test.example.com");
        let found = SelfWatcher::new(stream.as_bytes())
            .wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT)
            .await;
        assert_eq!(found, Err("the watch stream closed".to_string()));
    }

    #[tokio::test]
    async fn an_expired_wait_leaves_the_ready_frame_unread() {
        let stream = self_frame("tsd-renamed-7.test.example.com");
        let mut watch = SelfWatcher::new(stream.as_bytes());
        assert_eq!(
            watch
                .wait_for_self_name("tsd-renamed-7", Duration::ZERO)
                .await,
            Ok(false)
        );
        assert_eq!(
            watch
                .wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT)
                .await,
            Ok(true)
        );
    }

    #[tokio::test]
    async fn an_expired_pending_read_leaves_the_frame_unread() {
        let (reader, mut writer) = tokio::io::duplex(1024);
        let now = Cell::new(Instant::now());
        let mut watch = SelfWatcher {
            lines: BufReader::new(reader).lines(),
            now: || now.get(),
        };
        {
            let mut wait =
                std::pin::pin!(watch.wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT));
            assert!(
                wait.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            now.set(now.get() + super::RENAME_WAIT);
            writer
                .write_all(self_frame("tsd-renamed-7").as_bytes())
                .await
                .unwrap();
            assert_eq!(
                wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(false))
            );
        }
        drop(writer);
        assert_eq!(
            watch
                .wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT)
                .await,
            Ok(true)
        );
    }

    /// Return one ready frame per read and advance the watcher's clock by one second.
    /// A finite input turns a missed deadline into an EOF failure instead of a hang.
    struct ReadyFrames<'a> {
        now: &'a Cell<Instant>,
        frame: String,
        remaining: usize,
    }

    impl AsyncRead for ReadyFrames<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.remaining > 0 {
                self.remaining -= 1;
                self.now.set(self.now.get() + Duration::from_secs(1));
                buf.put_slice(self.frame.as_bytes());
            }
            Poll::Ready(Ok(()))
        }
    }

    fn noisy_watch<'a>(
        now: &'a Cell<Instant>,
        name: &str,
    ) -> SelfWatcher<BufReader<ReadyFrames<'a>>, impl Fn() -> Instant + 'a> {
        let reader = ReadyFrames {
            now,
            frame: self_frame(name),
            remaining: 100,
        };
        SelfWatcher {
            lines: BufReader::new(reader).lines(),
            now: || now.get(),
        }
    }

    #[tokio::test]
    async fn a_continuously_ready_stream_stops_at_the_deadline() {
        let start = Instant::now();
        let now = Cell::new(start);
        let found = noisy_watch(&now, "tsd-self-7")
            .wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT)
            .await;
        assert_eq!(found, Ok(false));
        assert_eq!(now.get(), start + super::RENAME_WAIT);
    }

    #[tokio::test]
    async fn a_matching_read_that_crosses_the_deadline_does_not_count() {
        let now = Cell::new(Instant::now());
        let found = noisy_watch(&now, "tsd-renamed-7")
            .wait_for_self_name("tsd-renamed-7", Duration::from_millis(500))
            .await;
        assert_eq!(found, Ok(false));
    }

    #[tokio::test]
    async fn the_initial_drain_is_bounded_on_a_noisy_stream() {
        let start = Instant::now();
        let now = Cell::new(start);
        let first = noisy_watch(&now, "tsd-self-7")
            .drain_initial_self_name(super::INITIAL_QUIET, super::INITIAL_DRAIN_BUDGET)
            .await;
        assert_eq!(first, Ok(Some("tsd-self-7".to_string())));
        assert_eq!(now.get(), start + super::INITIAL_DRAIN_BUDGET);
    }

    #[tokio::test]
    async fn a_malformed_frame_is_an_error() {
        let found = SelfWatcher::new("not json\n".as_bytes())
            .wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT)
            .await;
        assert!(
            found
                .as_ref()
                .is_err_and(|e| e.starts_with("watch frame is not a Response")),
            "{found:?}"
        );
    }

    #[tokio::test]
    async fn an_early_closure_is_an_error() {
        let found = SelfWatcher::new("".as_bytes())
            .wait_for_self_name("tsd-renamed-7", super::RENAME_WAIT)
            .await;
        assert_eq!(found, Err("the watch stream closed".to_string()));
    }

    async fn drain_open(stream: &str) -> Result<Option<String>, String> {
        let (reader, mut writer) = tokio::io::duplex(stream.len());
        writer.write_all(stream.as_bytes()).await.unwrap();
        let now = Cell::new(Instant::now());
        let mut watch = SelfWatcher {
            lines: BufReader::new(reader).lines(),
            now: || now.get(),
        };
        // Drain all buffered frames, then reach the quiet deadline with the writer still open.
        let mut drain = std::pin::pin!(
            watch.drain_initial_self_name(super::INITIAL_QUIET, super::INITIAL_DRAIN_BUDGET,)
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(drain.as_mut().poll(&mut cx).is_pending());
        now.set(now.get() + super::INITIAL_QUIET);
        let Poll::Ready(result) = drain.as_mut().poll(&mut cx) else {
            panic!("drain did not stop after the quiet interval");
        };
        result
    }

    #[tokio::test]
    async fn the_initial_drain_keeps_the_first_self_name() {
        let stream = [
            "{\"kind\":\"notify\",\"version\":\"1\"}\n".to_string(),
            self_frame("tsd-self-7.test.example.com"),
            self_frame("tsd-self-7-other.test.example.com"),
        ]
        .concat();
        assert_eq!(
            drain_open(&stream).await,
            Ok(Some("tsd-self-7.test.example.com".to_string()))
        );
    }

    #[tokio::test]
    async fn the_initial_drain_reports_a_missing_self_node() {
        let stream = [
            "{\"kind\":\"notify\",\"version\":\"1\"}\n",
            "{\"kind\":\"notify\",\"net_map\":[],\"self_change\":{\"stable_id\":\"nSELF\"}}\n",
        ]
        .concat();
        assert_eq!(drain_open(&stream).await, Ok(None));
    }

    #[tokio::test]
    async fn the_initial_drain_reports_a_malformed_frame_and_an_early_closure() {
        let malformed = SelfWatcher::new("{\"kind\":\n".as_bytes())
            .drain_initial_self_name(super::INITIAL_QUIET, super::INITIAL_DRAIN_BUDGET)
            .await;
        assert!(
            malformed
                .as_ref()
                .is_err_and(|e| e.starts_with("watch frame is not a Response")),
            "{malformed:?}"
        );
        let closed = SelfWatcher::new(self_frame("tsd-self-7").as_bytes())
            .drain_initial_self_name(super::INITIAL_QUIET, super::INITIAL_DRAIN_BUDGET)
            .await;
        assert_eq!(closed, Err("the watch stream closed".to_string()));
    }

    #[tokio::test]
    async fn the_frame_helper_reports_quiet_frames_and_names() {
        let (reader, mut writer) = tokio::io::duplex(1024);
        let mut watch = SelfWatcher::new(BufReader::new(reader));
        assert_eq!(
            watch
                .next_self_name(Instant::now() + Duration::from_millis(50))
                .await,
            Ok(None)
        );
        writer
            .write_all(self_frame("tsd-self-7").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            watch
                .next_self_name(Instant::now() + super::INITIAL_QUIET)
                .await,
            Ok(Some(Some("tsd-self-7".to_string())))
        );
    }

    #[test]
    fn a_self_name_matches_on_its_whole_first_label() {
        assert!(names_node("tsd-self-7.test.example.com", "tsd-self-7"));
        assert!(names_node("TSD-Self-7.test.example.com.", "tsd-self-7"));
        assert!(names_node("tsd-self-7", "tsd-self-7"));
        assert!(!names_node("tsd-self-77", "tsd-self-7"));
        assert!(!names_node("tsd-self-7x.test.example.com", "tsd-self-7"));
        assert!(!names_node("other.tsd-self-7.example.com", "tsd-self-7"));
        assert!(!names_node("tsd-renamed-7-other", "tsd-renamed-7"));
        assert!(!names_node("", "tsd-self-7"));
    }

    #[test]
    fn registration_requires_the_assigned_label() {
        let requested = "tsd-self-7";
        let assigned = "tsd-self-7-ab12cd34.test.example.com.";
        assert!(matches_registration(requested, requested, requested));
        assert!(matches_registration(
            "TSD-self-7-ab12cd34",
            requested,
            assigned
        ));
        assert!(!matches_registration(
            "tsd-self-7-other.test.example.com",
            requested,
            requested
        ));
        assert!(!matches_registration(
            "tsd-self-7-other",
            requested,
            assigned
        ));
        assert!(!matches_registration(requested, requested, assigned));
        assert!(!matches_registration(
            "tsd-self-77",
            requested,
            "tsd-self-77"
        ));
        assert!(!matches_registration(
            "tsd-self-7-",
            requested,
            "tsd-self-7-"
        ));
    }
}
