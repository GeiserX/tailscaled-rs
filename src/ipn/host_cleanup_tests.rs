//! A start after a stop, while the engine of the node before still takes its settings off the host.

use std::{future::pending, path::PathBuf, sync::Arc, time::Duration};

use tokio::{sync::Mutex, time::Instant};

use super::{
    Backend, UpOptions, WARN_HOST_CLEANUP,
    alwayson::Actor,
    auto_start::Shared,
    drive_up,
    host_cleanup::{HOST_CLEANUP_TIMEOUT, HostCleanup},
    profile,
    tests::{backend_with_work, recorded_builds, wait_for_bring_up_in_flight},
};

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
        assert!(!host.settle(tun, left, hangs).await);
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
        assert!(!host.settle(tun, left, slow).await);
        host.ended().await;
        let end = Duration::from_secs(if tun { 20 } else { 5 });
        assert!(begin.elapsed() - end < Duration::from_millis(10), "{tun}");

        assert!(host.settle(tun, left, async {}).await);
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
