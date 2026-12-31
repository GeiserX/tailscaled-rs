//! The start of the node again, after its engine has ended by itself or a start of the daemon's own has
//! failed. Without it the node stays down until somebody comes by, and on a remote machine nobody can.
//!
//! An engine can end by itself long after its start has succeeded. For example, it sets the first routes
//! only when the first network map is there, and it stops when that fails. Go ends the whole process then
//! (v1.106.8 `cmd/tailscaled/tailscaled.go:606-700`), and the service manager starts it again. Here the
//! daemon stays, so that `tnet status` can say what happened.

use std::time::Duration;

use tailscale::DeviceState;
use tokio::{task::JoinSet, time::Instant};

use super::{
    Backend,
    auto_start::{Shared, StartKey, start_again},
};

/// The wait before the first new start. Each start that fails doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(5);
/// How many first waits the longest wait is: 5 minutes. A node that runs that long without a break
/// begins at the first wait again.
const LONGEST: u32 = 60;

/// How a health warning tells the time of the next start. `tnet status` looks for it.
pub const WARN_STARTS_AGAIN: &str = "tailnetd starts it again at";

/// The next start of a node that is down but is meant to be up. Each new
/// [`generation`](Backend::generation) ends it: a bring-up, a `down`, a `logout`, a change of the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NextStart {
    due: Instant,
    /// The same moment, for people.
    at: chrono::DateTime<chrono::Utc>,
}

/// The new starts of the node.
#[derive(Debug)]
pub(super) struct Restarts {
    pub(super) first_wait: Duration,
    /// How many were planned since the node last ran for the longest wait, or since an operator's `up`.
    pub(super) planned: u32,
    next: Option<NextStart>,
}

impl Default for Restarts {
    fn default() -> Self {
        Self {
            first_wait: FIRST_WAIT,
            planned: 0,
            next: None,
        }
    }
}

impl Restarts {
    pub(super) fn longest_wait(&self) -> Duration {
        self.first_wait * LONGEST
    }

    pub(super) fn wait(&self) -> Duration {
        let doubled = self.first_wait * 2u32.saturating_pow(self.planned.min(16));
        doubled.min(self.longest_wait())
    }

    /// Somebody else decides now.
    pub(super) fn cancel(&mut self) {
        self.next = None;
    }
}

/// An error of a start that can go away by itself, so a later start can work. All other errors of a
/// start, such as a setting that the engine refuses, stay until somebody changes something.
#[derive(Debug)]
struct Temporary(String);

impl std::fmt::Display for Temporary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Temporary {}

pub(super) fn temporary(message: impl Into<String>) -> anyhow::Error {
    Temporary(message.into()).into()
}

/// `message` for the engine's error `e`, which decides whether it is temporary.
pub(super) fn engine_error(e: &tailscale::Error, message: String) -> anyhow::Error {
    use tailscale::{Error, InternalErrorKind};
    match e {
        Error::Timeout
        | Error::ProfileBusy
        | Error::KeyFileWrite
        | Error::Internal(InternalErrorKind::Actor) => temporary(message),
        _ => anyhow::Error::msg(message),
    }
}

fn is_temporary(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| cause.is::<Temporary>())
}

/// Starts the node again whenever it goes down by itself. A daemon-lifetime task of `tailnetd`, beside
/// [`enrolment_loop`](super::enrolment_loop). Never returns, and its starts end with it.
pub async fn restart_loop(backend: Shared) {
    let mut lifecycle = backend.lock().await.watch_lifecycle();
    // Not in this task: a start that hangs must not keep it from the device that replaces that start.
    let mut starts = JoinSet::new();
    loop {
        // Not a branch below: the end of a start would begin the time of `follow` again.
        while starts.try_join_next().is_some() {}
        let (engine, tried, longest, next) = {
            let be = backend.lock().await;
            lifecycle.borrow_and_update();
            (
                be.watch_state_receiver(),
                be.restarts.planned > 0,
                be.restarts.longest_wait(),
                be.restarts.next,
            )
        };
        tokio::select! {
            changed = lifecycle.changed() => {
                if changed.is_err() {
                    // The backend is gone: the daemon stops.
                    return;
                }
            }
            ended = follow(engine, tried.then_some(longest)) => {
                let mut be = backend.lock().await;
                if ended {
                    be.engine_ended().await;
                } else if matches!(be.current_device_state(), Some(DeviceState::Running)) {
                    be.restarts.planned = 0;
                }
            }
            () = until(next) => {
                let planned = {
                    let mut be = backend.lock().await;
                    if !be.take_next_start(next) {
                        continue;
                    }
                    be.generation
                };
                tracing::info!("starting the node again");
                let backend = backend.clone();
                starts.spawn(async move {
                    if let Err(e) = start_again(&backend, Some(planned)).await {
                        tracing::warn!(error = %format!("{e:#}"), "the node did not start again");
                    }
                });
            }
        }
    }
}

async fn until(next: Option<NextStart>) {
    match next {
        Some(next) => tokio::time::sleep_until(next.due).await,
        None => std::future::pending().await,
    }
}

/// Wait until the engine has ended (`true`): it closes the channel of its state then. Or until it has
/// been `Running` for `steady` without a break (`false`).
async fn follow(
    engine: Option<tokio::sync::watch::Receiver<DeviceState>>,
    steady: Option<Duration>,
) -> bool {
    let Some(mut state) = engine else {
        return std::future::pending().await;
    };
    loop {
        let running = matches!(*state.borrow_and_update(), DeviceState::Running);
        let steady = async {
            match steady {
                Some(steady) if running => tokio::time::sleep(steady).await,
                _ => std::future::pending().await,
            }
        };
        tokio::select! {
            changed = state.changed() => {
                if changed.is_err() {
                    return true;
                }
            }
            () = steady => return false,
        }
    }
}

impl Backend {
    /// Take down the installed device if its engine has ended by itself, and plan the next start.
    ///
    /// The daemon takes the device out in the same locked step in which it stops an engine. So an engine
    /// that has ended and is still installed was not asked to: not by a `down`, a `logout`, a `switch`, a
    /// rebuild or the end of the daemon.
    pub(super) async fn engine_ended(&mut self) {
        let Some(dev) = &self.device else {
            return;
        };
        if dev.watch_state().has_changed().is_ok() {
            return;
        }
        let ran = matches!(dev.device_state(), DeviceState::Running);
        // The engine tells why only in its log, but a route that it could not set is a warning too.
        let router = tailscale::health::codes::ROUTER;
        let cause = dev
            .health_state()
            .warnings
            .get(router)
            .map(|w| w.text.clone());
        tracing::error!(cause, "the engine of the node has ended by itself");
        // A key that the server has refused is not sent again.
        self.open_login();
        // A node that has logged in starts with that login. Another one still needs the auth key of the
        // start before, or the choice of a start at boot.
        let key = match self.retry_key.take() {
            Some(key) if !ran => key,
            None if !ran && !self.is_enrolled() => StartKey::AsAtBoot(None),
            _ => StartKey::KeepLogin,
        };
        // Wait until the engine has taken its routes, DNS settings and firewall rules out.
        self.stop_device().await;
        self.bump_generation();
        // Whoever started the node, it is the daemon's to start now, for a SIGHUP too.
        self.mark_boot_attempted_up();
        self.record_ended_engine(cause);
        self.plan_next_start();
        self.remember_start(key);
    }

    /// Plan the next start if `error` is one that can go away. In the locked step that recorded it.
    pub(super) fn plan_start_after(&mut self, error: &anyhow::Error) {
        if is_temporary(error) {
            self.plan_next_start();
        }
    }

    fn plan_next_start(&mut self) {
        if self.device.is_some() || !self.wants_running() || self.bring_up_in_flight() {
            return;
        }
        let wait = self.restarts.wait();
        self.restarts.planned = self.restarts.planned.saturating_add(1);
        self.restarts.next = Some(NextStart {
            due: Instant::now() + wait,
            at: chrono::Utc::now() + wait,
        });
        tracing::warn!("the node is down; starting it again in {wait:?}");
    }

    /// Whether `due` is still the next start. If so, it is taken: a start that then finds nothing to do
    /// must not be due again at once.
    fn take_next_start(&mut self, due: Option<NextStart>) -> bool {
        let now = due.is_some() && self.restarts.next == due;
        if now {
            self.restarts.cancel();
        }
        now
    }

    /// What the health warning about a node that is down says about the next start.
    pub(super) fn next_start_health(&self) -> Option<String> {
        let at = self.restarts.next?.at.format("%Y-%m-%d %H:%M:%S UTC");
        Some(format!("{WARN_STARTS_AGAIN} {at}"))
    }
}
