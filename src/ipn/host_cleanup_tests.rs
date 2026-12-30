//! A start after a stop, while the engine of the node before still takes its settings off the host.

use std::{future::pending, path::PathBuf, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    sync::Mutex,
    time::Instant,
};

use super::{
    Backend, EngineCache, UpOptions, WARN_HOST_CLEANUP,
    alwayson::Actor,
    auto_start::Shared,
    build_device, drive_up,
    host_cleanup::{HOST_CLEANUP_TIMEOUT, HostCleanup},
    profile, shutdown_orphan,
    tests::{backend_with_work, recorded_builds, wait_for_bring_up_in_flight},
};

fn cache(tun: bool) -> Option<EngineCache> {
    tun.then(|| EngineCache {
        dir: PathBuf::from("/nonexistent"),
        wipe_epoch: 0,
        coord: Default::default(),
    })
}

/// An engine in TUN mode that hangs is kept until its time is over. One without TUN is dropped at once.
#[tokio::test(start_paused = true)]
async fn only_an_engine_with_settings_on_the_host_gets_more_time() {
    let left = Duration::from_secs(5);
    for tun in [true, false] {
        let host = HostCleanup::default();
        let engine = Arc::new(());
        let begin = Instant::now();
        let held = engine.clone();
        let hangs = async move {
            pending::<()>().await;
            drop(held);
        };
        assert!(!host.settle(cache(tun), left, hangs).await);
        assert_eq!(begin.elapsed(), left);
        assert_eq!(
            (host.is_running(), Arc::strong_count(&engine) == 2),
            (tun, tun)
        );
        host.ended().await;
        let end = if tun { HOST_CLEANUP_TIMEOUT } else { left };
        assert!(begin.elapsed() - end < Duration::from_millis(10), "{tun}");
        assert_eq!(Arc::strong_count(&engine), 1, "{tun}");

        // One that ends in the background ends the wait.
        let begin = Instant::now();
        let slow = tokio::time::sleep(Duration::from_secs(20));
        assert!(!host.settle(cache(tun), left, slow).await);
        host.ended().await;
        let end = Duration::from_secs(if tun { 20 } else { 5 });
        assert!(begin.elapsed() - end < Duration::from_millis(10), "{tun}");

        assert!(host.settle(cache(tun), left, async {}).await);
        assert!(!host.is_running());
    }
}

/// A start that waits for the host, on a node that has its login.
async fn waiting_start(
    name: &str,
) -> (
    Shared,
    PathBuf,
    std::net::TcpListener,
    super::Cleaning,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let (be, dir, control) = backend_with_work(name, |work| work.want_running = false).await;
    let cleaning = be.host_cleanup.begin();
    let be = Arc::new(Mutex::new(be));
    let start = tokio::spawn({
        let be = be.clone();
        async move { drive_up(&be, None, None, UpOptions::default()).await }
    });
    wait_for_bring_up_in_flight(&be).await;
    // It would have built by now.
    tokio::time::sleep(Duration::from_millis(300)).await;
    (be, dir, control, cleaning, start)
}

fn builds(dir: &std::path::Path) -> usize {
    let default = profile::profile_netmap_cache_dir(dir, profile::DEFAULT_PROFILE_ID);
    recorded_builds(&default).len()
}

async fn says_so(be: &Backend) -> bool {
    be.status()
        .await
        .health
        .iter()
        .any(|h| h == WARN_HOST_CLEANUP)
}

#[tokio::test]
async fn a_start_waits_for_the_host_and_the_status_says_so() {
    let (be, dir, control, cleaning, start) = waiting_start("host-wait").await;
    let before = builds(&dir);
    // The lock is free meanwhile.
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        says_so(&*be.lock().await).await
    });
    assert!(status.await.unwrap());
    assert!(!start.is_finished());
    assert!(be.lock().await.device.is_none());

    drop(cleaning);
    start.await.unwrap().unwrap();
    assert_eq!(builds(&dir), before + 1);
    let mut be = be.lock().await;
    assert!(be.device.is_some());
    assert!(!says_so(&be).await);
    be.stop_device().await;
    drop(control);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Each of these ends the wait at once, before the host is clean, and the start builds nothing.
#[tokio::test]
async fn a_later_decision_ends_a_start_that_waits_for_the_host() {
    for what in ["down", "switch", "end of the daemon"] {
        let (be, dir, control, cleaning, start) = waiting_start("host-replaced").await;
        let before = builds(&dir);
        let mut end = None;
        match what {
            "down" => be.lock().await.down(Actor::Daemon).await.unwrap(),
            "switch" => be
                .lock()
                .await
                .switch_profile("work")
                .await
                .map(drop)
                .unwrap(),
            _ => {
                let be = be.clone();
                end = Some(tokio::spawn(
                    async move { be.lock().await.shutdown().await },
                ));
            }
        }
        if let Some(end) = end {
            // The end of the daemon waits for the host too.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!end.is_finished());
            drop(cleaning);
            end.await.unwrap();
            // Its command waits for a start that nobody makes; the process ends then.
            tokio::time::sleep(Duration::from_millis(300)).await;
            start.abort();
        } else {
            let ended = tokio::time::timeout(Duration::from_secs(5), start).await;
            ended.expect("the start still waits").unwrap().unwrap();
            assert!(be.lock().await.host_cleanup.is_running(), "{what}");
            drop(cleaning);
        }
        assert_eq!(builds(&dir), before, "{what}");
        let mut be = be.lock().await;
        assert!(be.device.is_none(), "{what}");
        be.stop_device().await;
        drop(control);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// A logout, a new login and the deletion of a profile do not wait for an engine that hangs. The engine has
/// closed its key feed, so no late save brings the node key back. What it writes to its cache after that goes
/// at its end, and a profile that was not wiped keeps its cache.
#[tokio::test]
async fn an_engine_that_hangs_brings_nothing_of_a_wiped_profile_back() {
    let cases = ["logout", "new login", "deletion", "switch and back"];
    let done = cases.map(|what| async move {
        let name = format!("host-wipe-{}", what.replace(' ', "-"));
        let (mut be, dir, control) =
            backend_with_work(&name, |work| work.want_running = false).await;
        be.up(None, UpOptions::default()).await.unwrap();
        let id = profile::DEFAULT_PROFILE_ID;
        if what == "deletion" {
            // The default profile cannot be deleted.
            be.stop_device().await;
            be.switch_profile("work").await.unwrap();
            be.up(None, UpOptions::default()).await.unwrap();
        }
        let id = if what == "deletion" { "work" } else { id };
        let files = profile::profile_netmap_cache_dir(&dir, id);
        let key = be.key_path.clone();
        assert!(key.exists(), "{what}");
        let coord = be.profile_cache_coordinator(id);
        let wipe_epoch = coord.inner.lock().await.wipe_epoch;
        // The test has no TUN device. This poses as one whose clean-up of the host hangs.
        be.tun_cache = Some(EngineCache {
            dir: files.clone(),
            wipe_epoch,
            coord,
        });
        // Without its server, a logout does not wait for an answer.
        drop(control);
        let (hangs, hang) = tokio::sync::watch::channel(());
        be.host_hangs = Some(hang);

        let actor = Actor::Operator { reason: None };
        let mut new_login = None;
        match what {
            "logout" => be.logout(actor).await.unwrap(),
            "new login" => {
                let opts = UpOptions {
                    force_reauth: true,
                    ..UpOptions::default()
                };
                let old = std::fs::read(&key).unwrap();
                new_login = Some((be.begin_up(opts, None).await.unwrap(), old));
            }
            "deletion" => {
                be.switch_profile(profile::DEFAULT_PROFILE_ID)
                    .await
                    .unwrap();
                be.delete_profile("work").await.map(drop).unwrap();
            }
            _ => {
                be.switch_profile("work").await.unwrap();
                be.switch_profile(id).await.unwrap();
            }
        }
        assert!(be.host_cleanup.is_running(), "{what}");
        let key_now = std::fs::read(&key).ok();

        // The engine goes on, and a peer expires.
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(files.join("late"), "peers of the old login").unwrap();
        drop(hangs);
        be.host_cleanup.ended().await;
        let kept = what == "switch and back";
        assert_eq!(files.join("late").exists(), kept, "{what}");
        assert_eq!(std::fs::read(&key).ok(), key_now, "{what}: a late save");
        match &new_login {
            // The build has a new key already.
            Some((_, old)) => assert_ne!(key_now.as_ref(), Some(old), "{what}"),
            None => assert_eq!(key_now.is_some(), kept, "{what}"),
        }
        be.stop_device().await;
        std::fs::remove_dir_all(dir).unwrap();
    });
    let [a, b, c, d] = done;
    tokio::join!(a, b, c, d);
}

/// The daemon ends while a command still stops the node of its own start, which something replaced. The
/// command is cancelled then, and the end waits for the host all the same.
#[tokio::test]
async fn the_end_of_the_daemon_waits_for_a_replaced_start_whose_command_is_cancelled() {
    let (mut be, dir, control) =
        backend_with_work("host-orphan", |work| work.want_running = false).await;
    let pending = be.begin_up(UpOptions::default(), None).await.unwrap();
    let built = build_device(&pending, None).await;
    be.down(Actor::Daemon).await.unwrap();
    let mut orphan = be.finish_up(pending, built).await.unwrap().unwrap();
    // The test has no TUN device. This poses as one.
    orphan.cleaning = Some(be.host_cleanup.begin());

    let mut command = Box::pin(shutdown_orphan(Some(orphan)));
    tokio::select! {
        biased;
        () = &mut command => panic!("the device cannot have stopped yet"),
        () = std::future::ready(()) => {}
    }
    drop(command);
    assert!(be.host_cleanup.is_running());
    let end = tokio::time::timeout(Duration::from_secs(20), be.shutdown());
    end.await.expect("the end of the daemon hangs");
    assert!(!be.host_cleanup.is_running());
    drop(control);
    std::fs::remove_dir_all(dir).unwrap();
}

/// `tnet status --watch` hears that the host is clean, with a node and without one.
#[tokio::test]
async fn a_status_watch_hears_when_the_host_is_clean() {
    for up in [false, true] {
        let (mut be, dir, control) =
            backend_with_work("host-watch", |work| work.want_running = false).await;
        if up {
            be.up(None, UpOptions::default()).await.unwrap();
        }
        let cleaning = be.host_cleanup.begin();
        let be = Arc::new(Mutex::new(be));
        let socket = dir.join("s");
        let listening = Arc::new(tokio::sync::Notify::new());
        let server = tokio::spawn({
            let (be, socket, listening) = (be.clone(), socket.clone(), listening.clone());
            async move {
                let ready = || listening.notify_one();
                crate::server::serve_with_ready(&socket, be, pending(), ready).await
            }
        });
        listening.notified().await;
        let (read, mut write) = tokio::net::UnixStream::connect(&socket)
            .await
            .unwrap()
            .into_split();
        write.write_all(b"{\"cmd\":\"watch\"}\n").await.unwrap();
        let mut lines = BufReader::new(read).lines();
        let mut cleaning = Some(cleaning);
        for warns in [true, false] {
            let heard = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let line = lines.next_line().await.unwrap().unwrap();
                    let crate::localapi::Response::Status(status) =
                        serde_json::from_str(&line).unwrap()
                    else {
                        panic!("{line}");
                    };
                    if status.health.iter().any(|h| h == WARN_HOST_CLEANUP) == warns {
                        return;
                    }
                }
            });
            heard
                .await
                .unwrap_or_else(|_| panic!("node up: {up}, no status with warning: {warns}"));
            cleaning.take();
        }
        server.abort();
        let _ = server.await;
        be.lock().await.stop_device().await;
        drop(control);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
