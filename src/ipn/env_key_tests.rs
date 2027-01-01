//! When the daemon uses an auth key that it has itself: `TS_AUTH_KEY`, or the `AuthKey` of the system policy. On a
//! real engine, against a control server on 127.0.0.1.

use std::time::Duration;

use tailscale::DeviceState;
use tokio::sync::watch;

use super::{
    Backend, ReloadAction, State, UpOptions, WifCreds,
    alwayson::Actor,
    auto_start::Shared,
    auto_start::StartKey,
    drive_auto_start, drive_reload_config, drive_up, enrolment_loop,
    late_start_tests::{Answer, Tailnet, control, control_for},
    reconnect_now,
    restart_tests::{Daemon, LONG, SOON, next_build, set_shields},
    tests::{
        BlockedPrefs, ENV_AUTH_KEY, POLICY_AUTH_KEY, block_builds, hold_builds, secret_marker,
        use_config, wait_for_bring_up_in_flight,
    },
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

/// The start after a SIGHUP, of a node whose start has failed.
async fn hup_while_down(node: &Daemon) -> &'static str {
    let mut be = node.be.lock().await;
    be.mark_boot_attempted_up();
    be.stop_device().await;
    drop(be);
    let hup = async || drive_auto_start(&node.be).await.unwrap();
    name_of(next_build(node, hup).await)
}

async fn lose_engine(node: &Daemon) -> &'static str {
    name_of(next_build(node, async || node.end_engine().await).await)
}

/// The start that the always-on policy makes some time after a `tnet down`.
async fn reconnect(node: &Daemon) -> &'static str {
    let armed = {
        let mut be = node.be.lock().await;
        be.down(Actor::Daemon).await.unwrap();
        be.on_permitted_disconnect(Some(Duration::ZERO));
        be.reconnect_tx.borrow().clone().expect("armed")
    };
    name_of(next_build(node, async || reconnect_now(&node.be, &armed).await).await)
}

/// A `tnet up` with workload-identity credentials.
async fn up_with_credentials(be: &Shared) {
    let wif = WifCreds::from_wire(None, Some("client".into()), None, None, None);
    drive_up(be, None, wif, UpOptions::default()).await.unwrap();
}

/// A config file without a key, for the node on `server`.
async fn use_file(node: &Daemon, server: &str) {
    use_file_with(node, server, None).await;
}

async fn use_file_with(node: &Daemon, server: &str, key: Option<&str>) {
    let mut file = serde_json::json!({
        "version": "alpha0", "ServerURL": server, "Locked": false, "ShieldsUp": true,
    });
    if let Some(key) = key {
        file["AuthKey"] = key.into();
    }
    use_config(&mut *node.be.lock().await, &node.dir, &file.to_string());
}

/// A new daemon takes the place of the one in `node`. An [`enrolment_loop`] of before ends here, because it sees
/// that its daemon is gone. So nothing forgets the choice of the new start, also if the node is `Running`.
async fn restart(node: &Daemon) {
    let mut be = node.be.lock().await;
    be.stop_device().await;
    *be = Backend::load(&node.dir).await.unwrap();
    be.auto_start(None).await.unwrap();
}

async fn force_reauth(node: &Daemon) {
    let opts = UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    drive_up(&node.be, None, None, opts).await.unwrap();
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
        // The user drops the key of the login that is open, without a key of their own.
        let sent = next_build(&node, async || node.up(Some("tskey-auth-USER")).await).await;
        assert_eq!(name_of(sent), "another", "{keys}: the key of the user");
        let sent = next_build(&node, async || force_reauth(&node).await).await;
        assert_eq!(
            name_of(sent),
            wanted,
            "{keys}: --force-reauth of an open login"
        );
        node.end().await;
    }
    for (keys, wanted) in [("TS_AUTH_KEY, policy", "TS_AUTH_KEY"), ("policy", "policy")] {
        let logged_in = LoggedIn::new("env-order-again").await;
        let node = &logged_in.node;
        give(keys);
        // The policy gives its key only to a node that needs a login.
        logged_in.expire().await;
        let sent = name_of(next_build(node, async || force_reauth(node).await).await);
        assert_eq!(sent, wanted, "{keys}: --force-reauth");
        logged_in.end().await;
    }
    give("");
}

/// The server has refused `TS_AUTH_KEY`. Only a user gets the key of the policy in its place.
#[tokio::test]
async fn an_up_takes_the_key_of_the_policy_after_the_one_of_the_environment_was_refused() {
    give("TS_AUTH_KEY, policy");
    let answer = watch::Sender::new(Answer::Refusal);
    let server = control(answer.subscribe()).await;
    let node = Daemon::on_server("env-refused", server, SOON).await;
    let enrolment = tokio::spawn(enrolment_loop(node.be.clone()));
    node.up(None).await;
    let refused = async |be: &Backend| be.open_login.is_some() && !be.has_open_key();
    node.until("refused", refused).await;
    answer.send_replace(Answer::Down);
    assert_eq!(lose_engine(&node).await, "none");
    let sent = next_build(&node, async || node.up(None).await).await;
    assert_eq!(name_of(sent), "policy");
    enrolment.abort();
    node.end().await;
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
                "the engine ends" => lose_engine(node).await,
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
            let node = Daemon::on_server("env-credentials", server, SOON).await;
            let up = async || up_with_credentials(&node.be).await;
            assert_eq!(name_of(next_build(&node, up).await), "none", "{keys}");
            let sent = match way {
                "set" => name_of(set_shields(&node, true).await),
                "the engine ends" => lose_engine(&node).await,
                "SIGHUP" => hup_while_down(&node).await,
                "reconnect" => reconnect(&node).await,
                _ => name_of(next_build(&node, async || node.up(None).await).await),
            };
            // The policy logs in a managed node that has no login.
            let wanted = match (way, keys) {
                ("up", _) | ("reconnect", "policy") => keys,
                _ => "none",
            };
            assert_eq!(sent, wanted, "{keys}, {way}");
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

/// A reload that builds the engine of a node again, or that only saves the settings, is no start. No later start of
/// the daemon's own logs the node in with `TS_AUTH_KEY` after it.
#[tokio::test]
async fn a_reload_that_is_no_start_gives_no_later_start_the_key_of_the_environment() {
    let mut wrong = Vec::new();
    for before in [
        "credentials",
        "credentials, during the build",
        "reconnect",
        "a refused key, then another server",
        "a login, then another server",
    ] {
        for way in ["the engine ends", "SIGHUP"] {
            let name = format!("{before}, {way}");
            let logged_in = LoggedIn::new("env-reload").await;
            let node = &logged_in.node;
            let answer = watch::Sender::new(Answer::Down);
            let second = control(answer.subscribe()).await;
            if before != "a login, then another server" {
                // A node that never logged in.
                logged_in.answer.send_replace(Answer::LoginUrl(1));
                node.be.lock().await.logout(Actor::Daemon).await.unwrap();
            }
            give("TS_AUTH_KEY");
            let first = node.be.lock().await.prefs.control_url.clone().unwrap();
            let mut server = first;
            let mut held = None;
            match before {
                "credentials" => {
                    next_build(node, async || up_with_credentials(&node.be).await).await;
                }
                "credentials, during the build" => {
                    let hold = hold_builds(&mut *node.be.lock().await).await;
                    let be = node.be.clone();
                    let up = tokio::spawn(async move { up_with_credentials(&be).await });
                    wait_for_bring_up_in_flight(&node.be).await;
                    held = Some((hold, up));
                }
                "reconnect" => {
                    give("");
                    node.up(None).await;
                    give("TS_AUTH_KEY");
                    assert_eq!(reconnect(node).await, "none", "{name}");
                }
                "a refused key, then another server" => {
                    logged_in.answer.send_replace(Answer::Refusal);
                    node.up(Some("tskey-auth-USER")).await;
                    let refused =
                        async |be: &Backend| be.open_login.is_some() && !be.has_open_key();
                    node.until("refused", refused).await;
                    server = second;
                }
                _ => server = second,
            }
            use_file(node, &server).await;
            let wanted = match held {
                Some(_) => ReloadAction::PersistedOnly,
                None => ReloadAction::Rebuild,
            };
            let reload = async || {
                let action = drive_reload_config(&node.be).await.unwrap();
                assert_eq!(action, Some(wanted), "{name}");
                if let Some((hold, up)) = held {
                    drop(hold);
                    up.await.unwrap();
                }
            };
            let sent = next_build(node, reload).await;
            if sent.is_some() {
                wrong.push(format!("{name}: the reload"));
            }
            let sent = match way {
                "SIGHUP" => hup_while_down(node).await,
                _ => lose_engine(node).await,
            };
            if sent != "none" {
                wrong.push(name);
            }
            logged_in.end().await;
        }
    }
    give("");
    assert!(wrong.is_empty(), "sent a key: {wrong:#?}");
}

/// The reconnect after a `tnet down` does not log a node in with `TS_AUTH_KEY`, and neither does a start after it.
/// The policy does log in a node that never had a login, and that login keeps its key.
#[tokio::test]
async fn a_start_after_a_reconnect_sends_what_the_reconnect_sent() {
    let mut wrong = Vec::new();
    for (keys, wanted) in [("TS_AUTH_KEY", "none"), ("policy", "policy")] {
        for way in ["the engine ends", "SIGHUP", "set"] {
            give("");
            let answer = watch::Sender::new(Answer::Down);
            let server = control(answer.subscribe()).await;
            let node = Daemon::on_server("env-reconnect", server, SOON).await;
            node.up(None).await;
            give(keys);
            assert_eq!(reconnect(&node).await, wanted, "{keys}: the reconnect");
            let sent = match way {
                "the engine ends" => lose_engine(&node).await,
                "SIGHUP" => hup_while_down(&node).await,
                _ => name_of(set_shields(&node, true).await),
            };
            if sent != wanted {
                wrong.push(format!("{keys}, {way}: {sent}"));
            }
            node.end().await;
        }
    }
    give("");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A new node that cannot start at boot, for example without a network, still logs in by itself later.
#[tokio::test]
async fn a_start_of_tailnetd_that_fails_before_there_is_an_engine_keeps_the_key_of_the_environment()
{
    for keys in ["TS_AUTH_KEY", "policy"] {
        for fails in ["in the build", "before the build"] {
            for way in ["the planned start", "SIGHUP", "reload"] {
                let name = format!("{keys}, {fails}, {way}");
                // Only a failure in the build can go away by itself.
                if (fails, way) == ("before the build", "the planned start") {
                    continue;
                }
                give(keys);
                let answer = watch::Sender::new(Answer::Down);
                let server = control(answer.subscribe()).await;
                let wait = if way == "the planned start" {
                    SOON
                } else {
                    LONG
                };
                let node = Daemon::on_server("env-boot", server.clone(), wait).await;
                let blocked = {
                    let mut be = node.be.lock().await;
                    be.prefs.want_running = true;
                    let blocked = match fails {
                        "in the build" => {
                            let cache = block_builds(&mut be).await;
                            // A new node has no node key.
                            std::fs::remove_file(&be.key_path).unwrap();
                            cache
                        }
                        _ => {
                            std::fs::write(&be.key_path, "not a key").unwrap();
                            be.key_path.clone()
                        }
                    };
                    be.auto_start(None).await.unwrap_err();
                    assert!(be.device.is_none(), "{name}");
                    blocked
                };
                let start = async || {
                    std::fs::remove_file(blocked).unwrap();
                    match way {
                        "the planned start" => {}
                        "SIGHUP" => drive_auto_start(&node.be).await.unwrap(),
                        _ => {
                            use_file(&node, &server).await;
                            let action = drive_reload_config(&node.be).await.unwrap();
                            assert_eq!(action, Some(ReloadAction::Start), "{name}");
                        }
                    }
                };
                let sent = name_of(next_build(&node, start).await);
                // With a config file the policy has no say.
                let wanted = match (keys, way) {
                    ("policy", "reload") => "none",
                    _ => keys,
                };
                assert_eq!(sent, wanted, "{name}");
                // Also after an engine that the server never answered.
                assert_eq!(lose_soon(&node).await, wanted, "{name}, the engine ends");
                node.end().await;
            }
        }
    }
    give("");
}

async fn lose_soon(node: &Daemon) -> &'static str {
    node.be.lock().await.restarts.first_wait = SOON;
    lose_engine(node).await
}

const FILE: &str = "tskey-auth-FILE";

/// A start of `tailnetd` that the server has not answered yet, or an engine for it that is still being built after a
/// first try that failed. Then a reload of a config file with `changed`.
///
/// Returns the keys of the reload and of the start after it.
async fn reload_after_boot(
    boot: &str,
    changed: &str,
    way: &str,
) -> (Option<StartKey>, &'static str, &'static str) {
    give("TS_AUTH_KEY");
    let answer = watch::Sender::new(Answer::Down);
    let server = control(answer.subscribe()).await;
    let second = control(answer.subscribe()).await;
    let name = format!("env-boot-reload-{}", changed.replace(' ', "-"));
    let node = Daemon::on_server(&name, server.clone(), LONG).await;
    let enrolment = tokio::spawn(enrolment_loop(node.be.clone()));
    let of_the_file = (changed == "no key").then_some(FILE);
    use_file_with(&node, &server, of_the_file).await;
    let mut held = None;
    {
        let mut be = node.be.lock().await;
        be.prefs.want_running = true;
        let key = of_the_file.map(Into::into);
        if boot.starts_with("building") {
            let cache = block_builds(&mut be).await;
            be.auto_start(key).await.unwrap_err();
            std::fs::remove_file(cache).unwrap();
            held = Some(hold_builds(&mut be).await);
        } else {
            be.auto_start(key).await.unwrap();
        }
    }
    let retry = match held {
        Some(hold) => {
            let be = node.be.clone();
            let retry = tokio::spawn(async move { drive_auto_start(&be).await });
            wait_for_bring_up_in_flight(&node.be).await;
            if boot == "building, login not open yet" {
                node.be.lock().await.open_login = None;
            }
            Some((hold, retry))
        }
        None => None,
    };
    if boot == "refused" {
        answer.send_replace(Answer::Refusal);
        let refused = async |be: &Backend| be.open_login.is_some() && !be.has_open_key();
        node.until("refused", refused).await;
        answer.send_replace(Answer::Down);
    }
    let server = if changed == "server" { second } else { server };
    use_file(&node, &server).await;
    let wanted = match retry {
        Some(_) => ReloadAction::PersistedOnly,
        None => ReloadAction::Rebuild,
    };
    let reload = async || {
        let action = drive_reload_config(&node.be).await.unwrap();
        assert_eq!(action, Some(wanted), "{boot}, {changed}");
        if let Some((hold, retry)) = retry {
            drop(hold);
            retry.await.unwrap().unwrap();
        }
    };
    let sent = name_of(next_build(&node, reload).await);
    let kept = node.be.lock().await.start_key;
    let later = match way {
        "SIGHUP" => hup_while_down(&node).await,
        _ => lose_soon(&node).await,
    };
    enrolment.abort();
    node.end().await;
    give("");
    (kept, sent, later)
}

/// A reload can end the login that the start of `tailnetd` began: the file names another server, or its key is gone.
/// Then that start is over, and `TS_AUTH_KEY` does not take the place of its key.
#[tokio::test]
async fn a_reload_that_ends_the_login_of_the_start_ends_that_start() {
    let mut wrong = Vec::new();
    for boot in [
        "no answer",
        "refused",
        "building",
        "building, login not open yet",
    ] {
        for changed in ["server", "no key"] {
            // Without a login, a key that is gone ends nothing.
            if (boot, changed) == ("building, login not open yet", "no key") {
                continue;
            }
            for way in ["the engine ends", "SIGHUP"] {
                let (kept, sent, later) = reload_after_boot(boot, changed, way).await;
                // A key that the server refused stays refused, so nothing takes its place.
                let over =
                    kept == Some(StartKey::KeepLogin) || (boot, changed) == ("refused", "no key");
                if !over || (sent, later) != ("none", "none") {
                    wrong.push(format!(
                        "{boot}, {changed}, {way}: {kept:?}, {sent}, {later}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The reverse: a reload that changes neither the server nor the key leaves a new node its start, and it still logs in
/// by itself.
#[tokio::test]
async fn a_reload_that_changes_no_login_leaves_a_new_node_its_key() {
    for boot in ["no answer", "building", "building, login not open yet"] {
        for way in ["the engine ends", "SIGHUP"] {
            let (kept, sent, later) = reload_after_boot(boot, "nothing", way).await;
            let name = format!("{boot}, {way}");
            assert_eq!(kept, Some(StartKey::AsAtBoot), "{name}");
            // The build that is under way has lost its login here, but the next start has the key.
            if boot != "building, login not open yet" {
                assert_eq!(sent, "TS_AUTH_KEY", "{name}");
            }
            assert_eq!(later, "TS_AUTH_KEY", "{name}");
        }
    }
}

/// A reload of a node that is up uses a new key of the config file. That does not make it a start of `tailnetd`, also
/// if the new engine cannot start or the key is gone again at the next reload.
#[tokio::test]
async fn a_new_key_of_the_file_for_a_node_that_is_up_does_not_bring_the_one_of_the_environment() {
    let mut wrong = Vec::new();
    for before in ["a login", "credentials", "an up without a key"] {
        for then in ["the key is gone", "the save fails"] {
            for way in ["the engine ends", "SIGHUP"] {
                let name = format!("{before}, {then}, {way}");
                let logged_in = LoggedIn::new("env-file-key").await;
                let node = &logged_in.node;
                let answer = watch::Sender::new(Answer::Down);
                let second = control(answer.subscribe()).await;
                if before != "a login" {
                    logged_in.answer.send_replace(Answer::LoginUrl(1));
                    node.be.lock().await.logout(Actor::Daemon).await.unwrap();
                    let up = async || match before {
                        "credentials" => up_with_credentials(&node.be).await,
                        _ => node.up(None).await,
                    };
                    next_build(node, up).await;
                }
                give("TS_AUTH_KEY");
                // Without a login on record, the file can have a new key for the same server too.
                let first = node.be.lock().await.prefs.control_url.clone().unwrap();
                let server = match before {
                    "a login" => second,
                    _ => first,
                };
                use_file_with(node, &server, Some(FILE)).await;
                let reload = async || {
                    drive_reload_config(&node.be).await.unwrap();
                };
                if then == "the save fails" {
                    let blocked = BlockedPrefs::new(&node.dir);
                    // Only a node without a saved key has to save its settings before a start.
                    node.be.lock().await.has_node_key = false;
                    let builds = node.builds().await;
                    drop(drive_reload_config(&node.be).await);
                    blocked.unblock();
                    assert_eq!(node.builds().await, builds, "{name}: no new engine");
                    assert!(node.be.lock().await.device.is_some(), "{name}");
                } else {
                    let sent = name_of(next_build(node, reload).await);
                    assert_eq!(sent, "another", "{name}: the key of the file");
                    use_file(node, &server).await;
                    let sent = name_of(next_build(node, reload).await);
                    assert_eq!(sent, "none", "{name}: the next reload");
                }
                let sent = match way {
                    "SIGHUP" => hup_while_down(node).await,
                    _ => lose_engine(node).await,
                };
                if sent != "none" {
                    wrong.push(format!("{name}: {sent}"));
                }
                logged_in.end().await;
            }
        }
    }
    give("");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
