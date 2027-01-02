//! Engines that the daemon has stopped but that still take their routes, firewall rules and DNS settings
//! off the host.
//!
//! In TUN mode that can take long, because the engine runs programs of the host for it and one of them can
//! hang. A `down` holds the lock of the backend, so it does not wait for all of it. The next start waits,
//! without the lock: two nodes must not change the host at the same time. The end of the daemon waits too,
//! because the end of the process cuts the engine off and leaves its settings on the host.

use std::{sync::Arc, time::Duration};

use tokio::sync::watch;

use super::EngineCache;

/// How long an engine in TUN mode gets to end, from its stop on.
///
/// The engine says that it can take about 41 seconds on Linux if every program of the host hangs, and that it
/// can wait 30 seconds for another process on macOS (`Runtime::graceful_shutdown`, `ts_runtime/src/lib.rs`,
/// 0.76.0). Check this again when the engine is raised. The service files in `packaging/` have to allow for it.
pub(super) const HOST_CLEANUP_TIMEOUT: Duration = Duration::from_secs(45);

/// The health warning while such an engine is there. `tnet up` looks for it.
pub const WARN_HOST_CLEANUP: &str = "The node that was stopped is still taking its network settings off this \
    host. A new start waits until that is done, for up to 45 seconds.";

/// How many such engines there are.
#[derive(Debug, Clone, Default)]
pub(super) struct HostCleanup(Arc<watch::Sender<usize>>);

/// One of them, until this is dropped.
#[derive(Debug)]
pub(super) struct Cleaning(HostCleanup);

impl Drop for Cleaning {
    fn drop(&mut self) {
        self.0.0.send_modify(|count| *count -= 1);
    }
}

impl HostCleanup {
    pub(super) fn begin(&self) -> Cleaning {
        self.0.send_modify(|count| *count += 1);
        Cleaning(self.clone())
    }

    /// Wait for `engine`, which ends with a stopped engine and owns it, for at most `left`. Whether it ended.
    ///
    /// If not, an engine in TUN mode, which has a `tun_cache`, goes on in the background for the rest of
    /// [`HOST_CLEANUP_TIMEOUT`]. Another one has nothing on the host and is dropped.
    ///
    /// Until its end the engine can write its netmap cache, for example when a peer expires. A logout or a
    /// deletion of the profile does not wait for it, so what it wrote after that is removed at its end.
    pub(super) async fn settle(
        &self,
        tun_cache: Option<EngineCache>,
        left: Duration,
        engine: impl Future<Output = ()> + Send + 'static,
    ) -> bool {
        let end = tokio::time::Instant::now() + HOST_CLEANUP_TIMEOUT;
        let mut engine = Box::pin(engine);
        if tokio::time::timeout(left, &mut engine).await.is_ok() {
            return true;
        }
        if let Some(cache) = tun_cache {
            tracing::warn!(
                "the engine did not stop within {left:.0?}; it goes on taking its network settings off the host"
            );
            let cleaning = self.begin();
            tokio::spawn(async move {
                if tokio::time::timeout_at(end, engine).await.is_ok() {
                    tracing::info!("the engine has stopped now");
                } else {
                    log_left_behind();
                }
                cache.remove_late_writes().await;
                drop(cleaning);
            });
        } else {
            tracing::warn!("the engine did not stop within {left:.0?}; dropping it");
        }
        false
    }

    pub(super) fn is_running(&self) -> bool {
        *self.0.borrow() > 0
    }

    /// Their number, and each change of it.
    pub(super) fn watch(&self) -> watch::Receiver<usize> {
        self.0.subscribe()
    }

    /// Wait until there is none. Each has its own limit, so this has none.
    pub(super) async fn ended(&self) {
        let mut count = self.watch();
        // The sender is in `self`, so this cannot fail.
        let _ = count.wait_for(|count| *count == 0).await;
    }
}

/// An engine in TUN mode did not end within [`HOST_CLEANUP_TIMEOUT`].
pub(super) fn log_left_behind() {
    tracing::error!(
        "the engine did not stop within {HOST_CLEANUP_TIMEOUT:?}. Its routes, firewall rules or DNS settings \
         can still be on this host. The next start of the node takes them over or removes them. If the node \
         is not to start again, restart the host."
    );
}
