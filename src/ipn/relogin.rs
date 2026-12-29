//! `up --force-reauth` on a node that control has accepted before: a new login, during which the
//! node keeps the key it has and goes on working with it.
//!
//! Go v1.106.0 restarts its control client and calls `StartLoginInteractive`
//! (`cmd/tailscale/cli/up.go:700-725`). Its engine stays up, and the old node key stays in use until
//! control accepts the new one, so a login that nobody finishes or that control refuses changes
//! nothing. Here [`Device::start_login_interactive`](tailscale::Device::start_login_interactive)
//! does the same on the live device. [`Backend::login_in_place`](super::Backend::login_in_place) and
//! [`Backend::begin_up`](super::Backend::begin_up) decide when that is possible.

use std::{
    sync::{Arc, Weak},
    time::Duration,
};

use tailscale::{BackendState, Device, DeviceState, LoginError, LoginEvent, LoginProgress};
use tokio::sync::watch;

use super::{KeySaved, STATUS_QUERY_TIMEOUT, State, state_from_device};
use crate::localapi::LoginReport;

/// How long to wait before the engine is asked again for a login it could not take yet.
const RETRY: Duration = Duration::from_millis(100);

/// How long a login waits for the first network map of a new device.
const FIRST_MAP: Duration = Duration::from_secs(10);

/// What to tell the operator when Tailnet Lock keeps the engine from replacing the node key. Go
/// signs the new key with the old one instead (`ipn/ipnlocal/network-lock.go`).
pub(super) const TAILNET_LOCKED: &str = "Tailnet Lock is on, and a new node key would need a new \
     signature: the node keeps its key. To log in with a new key anyway, run `tnet logout` and \
     `tnet up`, then sign the node from a signing node";

/// [`state_from_device`] for the live `dev`, with Go's answer for a node that waits for a person to
/// log in again: it is `Running` for as long as its old key works
/// (`ipn/ipnlocal/local.go:7251-7332`), and the URL is reported beside that.
pub(super) async fn device_report(dev: &Device) -> (State, Option<String>, Option<String>) {
    let (state, auth_url, error) = state_from_device(dev.device_state());
    if works_while_logging_in(dev).await {
        (State::Running, auth_url, error)
    } else {
        (state, auth_url, error)
    }
}

/// Whether `dev` waits for a person to log in while its tunnel works. The engine answers at once in
/// every state; the bound covers one that hangs.
pub(crate) async fn works_while_logging_in(dev: &Device) -> bool {
    matches!(dev.device_state(), DeviceState::NeedsLogin(_))
        && matches!(
            tokio::time::timeout(STATUS_QUERY_TIMEOUT, dev.status()).await,
            Ok(Ok(status)) if status.backend_state == BackendState::Running
        )
}

/// How far a login is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Progress {
    Waiting,
    Finished,
    /// It ended without a new key. The node keeps the one it has.
    Failed(String),
}

/// A login that `up --force-reauth` asked for on the installed device, and its result.
pub(super) struct Relogin {
    task: tokio::task::JoinHandle<()>,
    progress: watch::Receiver<Progress>,
}

impl Relogin {
    /// Follow a login that the engine has taken. `saved` was made before it.
    pub(super) fn follow(device: &Arc<Device>, login: LoginProgress, saved: KeySaved) -> Self {
        let state = device.watch_state();
        Self::spawn(async move |out| follow(state, login, saved.new_key_written(), out).await)
    }

    /// Log in once the device, which starts with the key it had, is up.
    pub(super) fn after_start(device: &Arc<Device>, saved: KeySaved) -> Self {
        let state = device.watch_state();
        // Weak: a login must not keep a stopped engine in memory.
        let device: Weak<Device> = Arc::downgrade(device);
        let written = saved.clone().written();
        let start = async move || match device.upgrade() {
            Some(device) => {
                // The node works with its old key only once it has a network map, which comes a moment
                // after the registration. An expired key can get none.
                let _ = tokio::time::timeout(FIRST_MAP, device.self_node()).await;
                let mut saved = saved.clone();
                saved.mark_key_seen();
                let login = device.start_login_interactive().await?;
                Ok((login, saved.new_key_written()))
            }
            None => Err(LoginError::Closed),
        };
        Self::spawn(async move |out| after_start(state, start, written, out).await)
    }

    fn spawn<F>(run: impl FnOnce(watch::Sender<Progress>) -> F) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (out, progress) = watch::channel(Progress::Waiting);
        Self {
            task: tokio::spawn(run(out)),
            progress,
        }
    }

    pub(super) fn is_waiting(&self) -> bool {
        *self.progress.borrow() == Progress::Waiting
    }

    pub(super) fn report(&self) -> LoginReport {
        match &*self.progress.borrow() {
            Progress::Waiting => LoginReport::default(),
            Progress::Finished => LoginReport {
                finished: true,
                error: None,
            },
            Progress::Failed(reason) => {
                // Control can repeat a key or a URL with credentials, and any local user can read
                // this.
                let reason = crate::prefs::redact_url_credentials_in_text(reason);
                LoginReport {
                    finished: true,
                    error: Some(crate::prefs::mask_tskey_in_output(&reason)),
                }
            }
        }
    }
}

impl Drop for Relogin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Wait until the device is up and start the login, unless its registration was one: control can
/// answer the old key with a login URL, and a second login would only replace that URL.
///
/// `start` also gives what waits for the new key on disk. `written` waits for a key that the
/// registration itself brought.
async fn after_start<S: Future<Output = bool>>(
    mut state: watch::Receiver<DeviceState>,
    start: impl AsyncFn() -> Result<(LoginProgress, S), LoginError>,
    written: impl Future<Output = bool>,
    out: watch::Sender<Progress>,
) {
    let mut asked = false;
    let logged_in = loop {
        match &*state.borrow_and_update() {
            DeviceState::NeedsLogin(_) | DeviceState::NeedsMachineAuth => asked = true,
            DeviceState::Running if asked => break true,
            DeviceState::Running | DeviceState::Expired | DeviceState::NodeRemoved => break false,
            // Still registering. `status` reports a refused registration by itself.
            _ => {}
        }
        if state.changed().await.is_err() {
            return;
        }
    };
    if logged_in {
        finish(written, &out).await;
        return;
    }
    let (login, saved) = loop {
        match start().await {
            Ok(started) => break started,
            // The engine is a moment behind the state it published, or its queue is full.
            Err(LoginError::Starting | LoginError::Busy) => tokio::time::sleep(RETRY).await,
            Err(e) => {
                tracing::warn!(error = %e, "could not start the login");
                out.send_replace(Progress::Failed(match e {
                    LoginError::TailnetLocked => TAILNET_LOCKED.to_owned(),
                    e => e.to_string(),
                }));
                return;
            }
        }
    };
    follow(state, login, saved, out).await;
}

/// Report a finished login once its key is `saved`: a daemon that dies before that starts again with
/// the old key. A save that keeps failing does not hold the login back, as in Go, which only logs it
/// (`ipn/ipnlocal/local.go:2083-2089`). The key writer goes on trying.
async fn finish(saved: impl Future<Output = bool>, out: &watch::Sender<Progress>) {
    if !saved.await {
        tracing::warn!("logged in, but the new node key is not on disk yet");
    }
    out.send_replace(Progress::Finished);
}

/// Report the result of `login`, and a new key only once it is `saved`.
async fn follow(
    mut state: watch::Receiver<DeviceState>,
    mut login: LoginProgress,
    saved: impl Future<Output = bool>,
    out: watch::Sender<Progress>,
) {
    let result = loop {
        match &*login.borrow_and_update() {
            Some(LoginEvent::Succeeded) => break Progress::Finished,
            Some(LoginEvent::Rejected(reason)) => break Progress::Failed(reason.clone()),
            // A URL to visit, or a failure that the engine tries again.
            _ => {}
        }
        if login.changed().await.is_err() {
            break Progress::Failed("another login or a logout ended this one".to_owned());
        }
    };
    if result == Progress::Finished {
        // The state tells of the old key until the first network map for the new one.
        use DeviceState::{Expired, NodeRemoved, Reauthenticating};
        let old = |s: &DeviceState| matches!(s, Expired | NodeRemoved | Reauthenticating);
        if state.wait_for(|state| !old(state)).await.is_err() {
            return;
        }
        tracing::info!("logged in again");
        finish(saved, &out).await;
    } else {
        // Control's text goes to the operator through `status`, not to the log.
        tracing::warn!("the login failed; the node keeps the key it has");
        out.send_replace(result);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use std::future::ready;

    use super::*;

    fn url() -> url::Url {
        "https://login.example/a".parse().unwrap()
    }

    /// Run [`after_start`] through `states`; the engine answers with `answers`, then with a login
    /// that has succeeded. Returns the result and how often the engine was asked.
    async fn run(states: &[DeviceState], answers: &[LoginError]) -> (Progress, usize) {
        let state = watch::Sender::new(DeviceState::Connecting);
        let (out, progress) = watch::channel(Progress::Waiting);
        let asked = AtomicUsize::new(0);
        let start = async || {
            let n = asked.fetch_add(1, Ordering::Relaxed);
            match answers.get(n) {
                Some(e) => Err(e.clone()),
                None => Ok((watch::channel(Some(LoginEvent::Succeeded)).1, ready(true))),
            }
        };
        let seen = state.subscribe();
        let feed = async {
            for next in states {
                state.send_replace(next.clone());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            drop(state);
        };
        tokio::join!(after_start(seen, start, ready(true), out), feed);
        let progress = progress.borrow().clone();
        (progress, asked.into_inner())
    }

    #[tokio::test(start_paused = true)]
    async fn a_login_starts_once_the_device_is_up() {
        use DeviceState as D;
        let (done, waiting) = (Progress::Finished, Progress::Waiting);
        assert_eq!(run(&[D::Running], &[]).await, (done.clone(), 1));
        // Not before, and not when the device goes first.
        assert_eq!(run(&[D::Connecting], &[]).await, (waiting.clone(), 0));
        // The registration was the login.
        for asked in [D::NeedsLogin(url()), D::NeedsMachineAuth] {
            assert_eq!(run(&[asked, D::Running], &[]).await, (done.clone(), 0));
        }
        // The engine needs another moment.
        let later = [LoginError::Starting, LoginError::Busy];
        assert_eq!(run(&[D::Running], &later).await, (done.clone(), 3));
        // The state still tells of the old key: finished only with the new network map.
        let renewed = [D::Expired, D::Reauthenticating, D::Running];
        assert_eq!(run(&renewed, &[]).await, (done, 1));
        for states in [&renewed[..1], &renewed[..2]] {
            assert_eq!(run(states, &[]).await, (waiting.clone(), 1));
        }
        let locked = run(&[D::Running], &[LoginError::TailnetLocked]).await;
        assert_eq!(locked, (Progress::Failed(TAILNET_LOCKED.into()), 1));
    }

    #[tokio::test]
    async fn a_login_ends_only_with_a_final_answer() {
        let state = watch::Sender::new(DeviceState::Running);
        let login = watch::Sender::new(None);
        let (out, progress) = watch::channel(Progress::Waiting);
        let task = tokio::spawn(follow(
            state.subscribe(),
            login.subscribe(),
            ready(true),
            out,
        ));
        for event in [LoginEvent::Url(url()), LoginEvent::UrlGone] {
            login.send_replace(Some(event));
            tokio::task::yield_now().await;
            assert_eq!(*progress.borrow(), Progress::Waiting);
        }
        login.send_replace(Some(LoginEvent::Rejected("no".into())));
        task.await.unwrap();
        assert_eq!(*progress.borrow(), Progress::Failed("no".into()));

        // The engine drops a login that a logout or another one replaced.
        let login = watch::Sender::new(None);
        let (out, progress) = watch::channel(Progress::Waiting);
        let replaced = login.subscribe();
        drop(login);
        follow(state.subscribe(), replaced, ready(true), out).await;
        assert!(matches!(&*progress.borrow(), Progress::Failed(_)));
    }

    /// A daemon that dies before the save starts again with the old key, so the operator must not
    /// hear of the new one before that.
    #[tokio::test]
    async fn a_login_is_finished_only_with_its_key_on_disk() {
        let running = watch::Sender::new(DeviceState::Running);
        let asked = watch::Sender::new(DeviceState::NeedsLogin(url()));
        for by_registration in [false, true] {
            for in_time in [true, false] {
                let (save, saved) = tokio::sync::oneshot::channel::<bool>();
                let saved = async { saved.await.unwrap() };
                let (out, progress) = watch::channel(Progress::Waiting);
                let task = if by_registration {
                    asked.send_replace(DeviceState::NeedsLogin(url()));
                    let start = async || {
                        Err::<(LoginProgress, std::future::Ready<bool>), _>(LoginError::Closed)
                    };
                    tokio::spawn(after_start(asked.subscribe(), start, saved, out))
                } else {
                    let login = watch::channel(Some(LoginEvent::Succeeded)).1;
                    tokio::spawn(follow(running.subscribe(), login, saved, out))
                };
                tokio::task::yield_now().await;
                asked.send_replace(DeviceState::Running);
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(*progress.borrow(), Progress::Waiting);
                save.send(in_time).unwrap();
                task.await.unwrap();
                assert_eq!(*progress.borrow(), Progress::Finished);
            }
        }
    }

    #[tokio::test]
    async fn a_refusal_is_reported_without_what_it_repeats_of_a_secret() {
        let login = Relogin::spawn(async |out: watch::Sender<Progress>| {
            out.send_replace(Progress::Failed(
                "tskey-auth-kABC-SECRET is not valid at https://bob:hunter2@control.example/a"
                    .into(),
            ));
        });
        login.progress.clone().changed().await.unwrap();
        let error = login.report().error.expect("a reason");
        assert!(error.contains("is not valid at https://"), "{error}");
        assert!(
            !error.contains("SECRET") && !error.contains("hunter2"),
            "{error}"
        );
    }
}
