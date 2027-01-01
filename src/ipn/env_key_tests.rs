//! When the daemon uses an auth key that it has itself: `TS_AUTH_KEY`, or the `AuthKey` of the system policy. On a
//! real engine, against a control server on 127.0.0.1.

use std::time::Duration;

use tailscale::DeviceState;
use tokio::sync::watch;

use super::{
    Backend, State, UpOptions, WifCreds,
    alwayson::Actor,
    drive_auto_start, drive_up, enrolment_loop,
    late_start_tests::{Answer, Tailnet, control, control_for},
    reconnect_now,
    restart_tests::{Daemon, LONG, SOON, next_build, set_shields},
    tests::{BlockedPrefs, ENV_AUTH_KEY, POLICY_AUTH_KEY, secret_marker},
};

const ENV: &str = "tskey-auth-ENV";
const POLICY: &str = "tskey-auth-POLICY";

/// Give the daemon these keys.
fn give(keys: &str) {
    let has = |name, key: &str| keys.contains(name).then(|| key.to_owned());
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = has("TS_AUTH_KEY", ENV));
    POLICY_AUTH_KEY.with(|k| *k.borrow_mut() = has("policy", POLICY));
}

fn name_of(sent: Option<u64>) -> &'static str {
    match sent {
        None => "none",
        Some(key) if key == secret_marker(ENV) => "TS_AUTH_KEY",
        Some(key) if key == secret_marker(POLICY) => "policy",
        _ => "another",
    }
}

/// A node that has logged in, and what its server does.
struct LoggedIn {
    node: Daemon,
    answer: watch::Sender<Answer>,
    tailnet: watch::Sender<Tailnet>,
    enrolment: tokio::task::JoinHandle<()>,
}

impl LoggedIn {
    async fn new(name: &str) -> Self {
        give("");
        let answer = watch::Sender::new(Answer::Accept);
        let tailnet = watch::Sender::new(Tailnet::default());
        let server = control_for(answer.subscribe(), tailnet.clone()).await;
        let node = Daemon::on_server(name, server, SOON).await;
        let enrolment = tokio::spawn(enrolment_loop(node.be.clone()));
        node.up(Some("tskey-auth-FIRST")).await;
        node.until("on record", async |be| {
            be.prefs.has_logged_in
                && be.start_key.is_none()
                && be.current_device_state() == Some(DeviceState::Running)
        })
        .await;
        Self {
            node,
            answer,
            tailnet,
            enrolment,
        }
    }

    /// The server ends the login. From then on it gives a login link.
    async fn expire(&self) {
        self.answer.send_replace(Answer::LoginUrl(1));
        self.tailnet.send_modify(Tailnet::expire);
        let ended = async |be: &Backend| be.current_device_state() == Some(DeviceState::Expired);
        self.node.until("ended", ended).await;
    }

    async fn end(self) {
        self.enrolment.abort();
        self.node.end().await;
    }
}

async fn hup(node: &Daemon) -> &'static str {
    let needs_login = async |be: &Backend| be.engine_state().await == Some(State::NeedsLogin);
    node.until("needs a login", needs_login).await;
    let hup = async || drive_auto_start(&node.be).await.unwrap();
    name_of(next_build(node, hup).await)
}

/// A new daemon takes the place of the one in `node`.
async fn restart(node: &Daemon) {
    let mut be = node.be.lock().await;
    be.stop_device().await;
    *be = Backend::load(&node.dir).await.unwrap();
    be.auto_start(None).await.unwrap();
}

/// Go asks the policy last (v1.106.8 `ipn/ipnlocal/local.go:3297`). A start of `tailnetd` has that order too.
#[tokio::test]
async fn an_up_takes_the_key_of_the_environment_before_the_one_of_the_policy() {
    for (keys, wanted) in [
        ("TS_AUTH_KEY, policy", "TS_AUTH_KEY"),
        ("TS_AUTH_KEY", "TS_AUTH_KEY"),
        ("policy", "policy"),
        ("", "none"),
    ] {
        give(keys);
        let answer = watch::Sender::new(Answer::Down);
        let server = control(answer.subscribe()).await;
        let node = Daemon::on_server("env-order", server, LONG).await;
        let sent = next_build(&node, async || node.up(None).await).await;
        assert_eq!(name_of(sent), wanted, "{keys}");
        // The login that is open keeps its key.
        assert_eq!(name_of(set_shields(&node, true).await), wanted, "{keys}");
        let sent = next_build(&node, async || node.up(None).await).await;
        assert_eq!(name_of(sent), wanted, "{keys}: a second up");
        node.end().await;
    }
    for (keys, wanted) in [("TS_AUTH_KEY, policy", "TS_AUTH_KEY"), ("policy", "policy")] {
        let logged_in = LoggedIn::new("env-order-again").await;
        let node = &logged_in.node;
        give(keys);
        // The policy gives its key only to a node that needs a login.
        logged_in.expire().await;
        let opts = UpOptions {
            force_reauth: true,
            ..UpOptions::default()
        };
        let up = async || drive_up(&node.be, None, None, opts).await.unwrap();
        let sent = name_of(next_build(node, up).await);
        assert_eq!(sent, wanted, "{keys}: --force-reauth");
        logged_in.end().await;
    }
    give("");
}

/// An admin who ends a login wants a person to log in again. Only a start of `tailnetd` uses `TS_AUTH_KEY` then.
#[tokio::test]
async fn no_later_start_sends_a_key_of_the_daemon_after_the_server_has_ended_the_login() {
    for keys in ["TS_AUTH_KEY", "policy"] {
        for way in ["SIGHUP", "set", "the engine ends", "restart"] {
            let logged_in = LoggedIn::new("env-ended").await;
            let node = &logged_in.node;
            give(keys);
            logged_in.expire().await;
            node.be.lock().await.mark_boot_attempted_up();
            let sent = match way {
                "SIGHUP" => hup(node).await,
                "set" => name_of(set_shields(node, true).await),
                "the engine ends" => {
                    name_of(next_build(node, async || node.end_engine().await).await)
                }
                _ => name_of(next_build(node, async || restart(node).await).await),
            };
            let by_restart = (way, keys) == ("restart", "TS_AUTH_KEY");
            let wanted = if by_restart { keys } else { "none" };
            assert_eq!(sent, wanted, "{keys}, {way}");
            // What the start of `tailnetd` has sent goes on with the next start.
            assert_eq!(hup(node).await, wanted, "{keys}, {way}, SIGHUP");
            logged_in.end().await;
        }
    }
    give("");
}

/// Workload-identity credentials are for the `up` that has them. A later start of the daemon's own does not log the
/// node in with another key instead. A plain `tnet up` can.
#[tokio::test]
async fn no_later_start_sends_a_key_of_the_daemon_in_place_of_the_credentials_of_a_user() {
    for keys in ["TS_AUTH_KEY", "policy"] {
        for way in ["set", "the engine ends", "SIGHUP", "reconnect", "up"] {
            give(keys);
            let answer = watch::Sender::new(Answer::Down);
            let server = control(answer.subscribe()).await;
            let node = Daemon::on_server("env-wif", server, SOON).await;
            let wif = WifCreds::from_wire(None, Some("client".into()), None, None, None);
            let up = async || {
                let opts = UpOptions::default();
                drive_up(&node.be, None, wif, opts).await.unwrap();
            };
            assert_eq!(name_of(next_build(&node, up).await), "none", "{keys}");
            let sent = match way {
                "set" => set_shields(&node, true).await,
                "the engine ends" => next_build(&node, async || node.end_engine().await).await,
                "SIGHUP" => {
                    let mut be = node.be.lock().await;
                    be.mark_boot_attempted_up();
                    be.stop_device().await;
                    drop(be);
                    let hup = async || drive_auto_start(&node.be).await.unwrap();
                    next_build(&node, hup).await
                }
                "reconnect" => {
                    let armed = {
                        let mut be = node.be.lock().await;
                        be.down(Actor::Daemon).await.unwrap();
                        be.on_permitted_disconnect(Some(Duration::ZERO));
                        be.reconnect_tx.borrow().clone().expect("armed")
                    };
                    next_build(&node, async || reconnect_now(&node.be, &armed).await).await
                }
                _ => next_build(&node, async || node.up(None).await).await,
            };
            // The policy logs in a managed node that has no login.
            let wanted = match (way, keys) {
                ("up", _) | ("reconnect", "policy") => keys,
                _ => "none",
            };
            assert_eq!(name_of(sent), wanted, "{keys}, {way}");
            node.end().await;
        }
    }
    give("");
}

/// After a logout that is not saved, a start of `tailnetd` logs the node in again with `TS_AUTH_KEY`, as the error
/// says. The policy does not: its key is for a node without a login on record.
#[tokio::test]
async fn a_logout_that_is_not_saved_can_be_undone_by_the_key_of_the_environment_only() {
    for (keys, wanted) in [("TS_AUTH_KEY", "TS_AUTH_KEY"), ("policy", "none")] {
        let logged_in = LoggedIn::new("env-unsaved").await;
        let node = &logged_in.node;
        logged_in.answer.send_replace(Answer::LoginUrl(1));
        give(keys);
        let blocked = BlockedPrefs::new(&node.dir);
        let error = node.be.lock().await.logout(Actor::Daemon).await;
        blocked.unblock();
        let error = error.unwrap_err().to_string();
        assert!(error.contains("auth key is in the environment"), "{error}");
        let sent = next_build(node, async || restart(node).await).await;
        assert_eq!(name_of(sent), wanted, "{keys}: restart");
        assert_eq!(hup(node).await, wanted, "{keys}: SIGHUP");
        logged_in.end().await;
    }
    give("");
}
