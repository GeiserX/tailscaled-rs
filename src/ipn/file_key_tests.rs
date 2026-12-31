//! What becomes of the auth key of the config file while its login is open, after the control server has
//! taken it, and after the server has refused it. On a real engine, against a control server on 127.0.0.1.

use std::time::Duration;

use tailscale::{DeviceState, RegistrationError};
use tokio::sync::watch;

use super::{
    Backend, UpOptions, UpOrigin,
    alwayson::Actor,
    auto_start::{KeySource, LoginChange, OpenLogin, WARN_FILE_KEY_REFUSED},
    drive_reload_config, drive_up,
    late_start_tests::{Answer, Tailnet, control, control_for},
    profile, reconnect_now,
    restart_tests::{
        Daemon, LONG, SOON, down, next_build, node_with_an_expired_login, reload_with, set_shields,
    },
    syspolicy,
    tests::{secret_marker, use_config},
};

const B: &str = "tskey-auth-B";
const C: &str = "tskey-auth-C";

/// Whether `tnet status` says that the server refused the key of the file. No text has a key.
async fn says_refused(be: &Backend) -> bool {
    let health = be.status().await.health;
    assert!(
        !health.iter().any(|text| text.contains("tskey-")),
        "{health:?}"
    );
    health.iter().any(|text| text == WARN_FILE_KEY_REFUSED)
}

/// A node with a login that has ended, and with an open login with the key B of the file.
async fn node_with_an_open_login(name: &str) -> (Daemon, String, watch::Sender<Answer>) {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login(name, &answer).await;
    answer.send_replace(Answer::Down);
    let sent = reload_with(&node, &server, B).await;
    assert_eq!(sent, Some(secret_marker(B)));
    (node, server, answer)
}

/// The same after the server has refused B.
async fn node_with_a_refused_key(name: &str) -> (Daemon, String, watch::Sender<Answer>) {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login(name, &answer).await;
    answer.send_replace(Answer::Refusal);
    reload_with(&node, &server, B).await;
    let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
    node.until("refused", says_refused).await;
    loops.abort();
    (node, server, answer)
}

/// A node that has never logged in, with the key B of the file.
async fn new_node(name: &str, answer: &watch::Sender<Answer>) -> (Daemon, String) {
    let server = control(answer.subscribe()).await;
    let node = Daemon::on_server(name, server.clone(), LONG).await;
    let sent = reload_with(&node, &server, B).await;
    assert_eq!(sent, Some(secret_marker(B)));
    (node, server)
}

async fn write_file(node: &Daemon, file: serde_json::Value) {
    let mut be = node.be.lock().await;
    use_config(&mut be, &node.dir, &file.to_string());
}

/// Reload the file `file` while no start can read the node key.
async fn failing_reload(node: &Daemon, file: serde_json::Value) {
    write_file(node, file).await;
    let key_path = node.be.lock().await.key_path.clone();
    let node_key = std::fs::read(&key_path).unwrap();
    std::fs::write(&key_path, "not a key").unwrap();
    drive_reload_config(&node.be).await.unwrap_err();
    std::fs::write(&key_path, node_key).unwrap();
}

/// A reload that fails before the old device stops changes nothing: that device goes on with its key, and
/// later starts need that key.
#[tokio::test]
async fn a_reload_that_fails_keeps_the_open_login() {
    // With another key, and with none, which only builds the node again.
    for key in [Some(C), None] {
        let (node, server, answer) = node_with_an_open_login("failed-open").await;
        let mut file = serde_json::json!({
            "version": "alpha0", "ServerURL": server, "Locked": false,
        });
        if let Some(key) = key {
            file["AuthKey"] = key.into();
        }
        failing_reload(&node, file).await;
        let sent = set_shields(&node, true).await;
        assert_eq!(sent, Some(secret_marker(B)), "{key:?}");
        // The answer to that key counts too.
        let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
        answer.send_replace(Answer::Refusal);
        node.until("refused", says_refused).await;
        loops.abort();
        node.end().await;
    }
}

/// The same after a refusal: the status goes on to say it, and the new key is still a new one.
#[tokio::test]
async fn a_reload_that_fails_keeps_the_refusal_and_the_new_key() {
    let (node, server, answer) = node_with_a_refused_key("failed-refused").await;
    answer.send_replace(Answer::Down);
    assert_eq!(set_shields(&node, true).await, None);
    let file = serde_json::json!({
        "version": "alpha0", "ServerURL": server, "AuthKey": C, "Locked": false,
    });
    failing_reload(&node, file).await;
    assert!(says_refused(&*node.be.lock().await).await);
    let sent = reload_with(&node, &server, C).await;
    assert_eq!(sent, Some(secret_marker(C)));
    node.end().await;
}

/// A start that is refused while the old device is still up. The answer to the key of that device says
/// nothing about the key that no device got.
#[tokio::test]
async fn an_answer_to_the_old_key_does_not_count_for_the_new_one() {
    let (node, server, answer) = node_with_an_open_login("not-the-new-one").await;
    {
        let mut be = node.be.lock().await;
        let old = be.device.clone().unwrap();
        let login = OpenLogin::new(C.into(), KeySource::File, &server.parse().unwrap(), true);
        let file = LoginChange::Read {
            login: Some(Some(login)),
            renews: true,
            seen: Some(C.into()),
        };
        let opts = UpOptions {
            expected_profile: Some("another".to_owned()),
            ..UpOptions::default()
        };
        let begun = be.begin_up_from(opts, None, UpOrigin::Daemon, None, file);
        assert!(begun.await.is_err());
        assert!(std::sync::Arc::ptr_eq(&old, be.device.as_ref().unwrap()));
    }
    let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
    answer.send_replace(Answer::Refusal);
    node.until("B is refused", says_refused).await;
    loops.abort();
    let sent = reload_with(&node, &server, C).await;
    assert_eq!(sent, Some(secret_marker(C)));
    node.end().await;
}

/// A node that waits for the approval of an admin is registered: the server took the key. The engine
/// forgets that state when the connection drops, and the daemon must not.
#[tokio::test]
async fn a_node_that_waits_for_approval_has_used_its_key() {
    let answer = watch::Sender::new(Answer::Approval);
    let (node, _) = new_node("approval", &answer).await;
    let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
    node.until("the login is on record", async |be| be.prefs.has_logged_in)
        .await;
    answer.send_replace(Answer::Down);
    let lost = DeviceState::Connecting;
    let states = [lost].into();
    {
        let be = node.be.lock().await;
        *be.test_device_states.lock().unwrap() = states;
        // From the loop, and not only from the last look at the stop.
        assert!(be.open_login.is_none());
    }
    assert_eq!(set_shields(&node, true).await, None);
    loops.abort();
    node.end().await;
}

/// After a refusal, a login by hand that waits for the approval of an admin ends the warning.
#[tokio::test]
async fn a_login_by_hand_ends_the_warning() {
    for then in [Answer::Approval, Answer::Accept] {
        let answer = watch::Sender::new(Answer::Refusal);
        let (node, _) = new_node("by-browser", &answer).await;
        let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
        node.until("refused", says_refused).await;
        answer.send_replace(Answer::LoginUrl(1));
        assert_eq!(set_shields(&node, true).await, None);
        node.until("a login link", async |be| {
            matches!(be.current_device_state(), Some(DeviceState::NeedsLogin(_)))
        })
        .await;
        assert!(says_refused(&*node.be.lock().await).await, "{then:?}");
        answer.send_replace(then);
        node.until("no warning", async |be| !says_refused(be).await)
            .await;
        loops.abort();
        node.end().await;
    }
}

/// The warning is about one key at one server, while the node is meant to be up.
#[tokio::test]
async fn the_warning_ends_with_its_login() {
    for way in [
        "down",
        "the same server",
        "another server",
        "key of the user",
        "logout",
        "switch",
    ] {
        let (node, server, answer) = node_with_a_refused_key("warning-ends").await;
        answer.send_replace(Answer::Down);
        let other = control(answer.subscribe()).await;
        let up_at = async |server: &str| {
            let opts = UpOptions {
                control_url: Some(server.to_owned()),
                ..UpOptions::default()
            };
            drive_up(&node.be, None, None, opts).await.unwrap();
        };
        match way {
            "down" => down(&node).await,
            "the same server" => up_at(&server).await,
            "another server" => up_at(&other).await,
            "key of the user" => node.up(Some("tskey-auth-USER")).await,
            "logout" => {
                let mut be = node.be.lock().await;
                be.logout(Actor::Daemon).await.unwrap();
                be.prefs.want_running = true;
            }
            _ => {
                let mut be = node.be.lock().await;
                be.switch_to_empty_profile().await.unwrap();
                be.prefs.want_running = true;
            }
        }
        let stays = way == "the same server";
        assert_eq!(says_refused(&*node.be.lock().await).await, stays, "{way}");
        if way == "down" {
            // Nobody has looked at the file since, so the next `up` still says it.
            node.up(None).await;
            assert!(says_refused(&*node.be.lock().await).await);
        }
        node.end().await;
    }
}

/// The file switches off a node whose key was refused. The next `up` does not send that key, and a reload
/// that switches the node on tries it once more.
#[tokio::test]
async fn a_file_that_switches_the_node_off_keeps_the_refusal() {
    let answer = watch::Sender::new(Answer::Refusal);
    let (node, server) = new_node("off-refused", &answer).await;
    let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
    node.until("refused", says_refused).await;
    loops.abort();
    answer.send_replace(Answer::Down);
    let file = serde_json::json!({
        "version": "alpha0", "ServerURL": server, "AuthKey": B, "Locked": false, "Enabled": false,
    });
    write_file(&node, file).await;
    for _ in 0..2 {
        drive_reload_config(&node.be).await.unwrap();
        assert!(node.be.lock().await.device.is_none());
    }
    let sent = next_build(&node, async || node.up(None).await).await;
    assert_eq!(sent, None);
    assert!(says_refused(&*node.be.lock().await).await);
    let sent = reload_with(&node, &server, B).await;
    assert_eq!(sent, Some(secret_marker(B)));
    node.end().await;
}

/// The same for a new key, on a node whose login has ended and that had no key of the file before.
#[tokio::test]
async fn a_new_key_that_comes_when_the_file_switches_the_node_off_is_not_lost() {
    for by_reload in [true, false] {
        let answer = watch::Sender::new(Answer::Accept);
        let (node, server) = node_with_an_expired_login("off-new", &answer).await;
        answer.send_replace(Answer::Down);
        let file = serde_json::json!({
            "version": "alpha0", "ServerURL": server, "AuthKey": C, "Locked": false, "Enabled": false,
        });
        write_file(&node, file).await;
        drive_reload_config(&node.be).await.unwrap();
        assert!(node.be.lock().await.device.is_none());
        let sent = match by_reload {
            true => reload_with(&node, &server, C).await,
            false => next_build(&node, async || node.up(None).await).await,
        };
        assert_eq!(sent, Some(secret_marker(C)), "by a reload: {by_reload}");
        node.end().await;
    }
}

/// While the login cannot be saved, the daemon still sees the answer to the key of the file.
#[tokio::test]
async fn a_full_disk_does_not_hide_the_answer() {
    for then in [Answer::Refusal, Answer::Approval] {
        let answer = watch::Sender::new(Answer::Down);
        let (node, _) = new_node("full-disk", &answer).await;
        let prefs_path = {
            let mut be = node.be.lock().await;
            be.login_unsaved = true;
            be.prefs_path.clone()
        };
        // No file can replace a directory.
        std::fs::remove_file(&prefs_path).ok();
        std::fs::create_dir(&prefs_path).unwrap();
        let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
        answer.send_replace(then);
        let answered = async |be: &Backend| match then {
            Answer::Refusal => be.open_login.as_ref().is_some_and(|login| login.refused),
            _ => be.open_login.is_none(),
        };
        node.until("the answer", answered).await;
        // The save goes on failing, and the loop waits between two tries.
        let saves = node.be.lock().await.saves;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let more = node.be.lock().await.saves - saves;
        assert!(more <= 1, "{then:?}: {more} saves");
        assert!(node.be.lock().await.login_unsaved);
        loops.abort();
        std::fs::remove_dir(&prefs_path).unwrap();
        node.end().await;
    }
}

/// `up --force-reauth` on a node that is up starts the login on the same device. That is a login of the
/// user too, so the warning about the key of the file ends.
#[tokio::test]
async fn a_forced_login_in_place_ends_the_warning() {
    let (node, _server, answer) = node_with_a_refused_key("in-place").await;
    answer.send_replace(Answer::Down);
    assert_eq!(set_shields(&node, true).await, None);
    answer.send_replace(Answer::Accept);
    node.until("the old login has ended", async |be| {
        be.current_device_state() == Some(DeviceState::Expired)
    })
    .await;
    assert!(says_refused(&*node.be.lock().await).await);
    let device = node.be.lock().await.device.clone().unwrap();
    answer.send_replace(Answer::LoginUrl(1));
    let opts = UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    drive_up(&node.be, None, None, opts).await.unwrap();
    {
        let be = node.be.lock().await;
        assert!(std::sync::Arc::ptr_eq(&device, be.device.as_ref().unwrap()));
        assert!(be.open_login.is_none());
        assert!(!says_refused(&be).await);
    }
    drop(device);
    node.end().await;
}

/// `up --reset` drops the server that the user chose, and the policy names it again. So the server stays
/// the same, and the key too.
#[tokio::test]
async fn a_server_from_the_policy_keeps_the_key() {
    let (node, server, _answer) = node_with_an_open_login("policy-server").await;
    let policy = serde_json::json!({ "LoginURL": server }).to_string();
    let policy = syspolicy::resolve_json_for_test(&policy).unwrap();
    node.be.lock().await.test_sys_policy = Some(policy);
    let opts = UpOptions {
        reset: true,
        ..UpOptions::default()
    };
    let up = async || drive_up(&node.be, None, None, opts).await.unwrap();
    assert_eq!(next_build(&node, up).await, Some(secret_marker(B)));
    node.end().await;
}

/// The file gets another key while it switches the node off. The reload that switches the node on uses it.
#[tokio::test]
async fn a_new_key_in_a_file_that_switches_the_node_off_is_used_later() {
    let (node, server, answer) = node_with_a_refused_key("off").await;
    answer.send_replace(Answer::Down);
    let file = serde_json::json!({
        "version": "alpha0", "ServerURL": server, "AuthKey": C, "Locked": false, "Enabled": false,
    });
    write_file(&node, file).await;
    drive_reload_config(&node.be).await.unwrap();
    assert!(node.be.lock().await.device.is_none());
    for _ in 0..2 {
        let sent = reload_with(&node, &server, C).await;
        assert_eq!(sent, Some(secret_marker(C)));
    }
    node.end().await;
}

/// The server answers while the daemon takes the device down. The stop keeps that answer, also when the
/// end of the engine takes longer than the daemon waits.
#[tokio::test]
async fn an_answer_during_the_stop_counts() {
    for (then, hangs) in [
        (Answer::Refusal, false),
        (Answer::Approval, false),
        (Answer::Refusal, true),
    ] {
        let name = format!("{then:?}, hangs: {hangs}");
        let answer = watch::Sender::new(Answer::Hold);
        let (node, _) = new_node("during-stop", &answer).await;
        let (hold, hang) = watch::channel(());
        {
            let mut be = node.be.lock().await;
            assert_eq!(be.current_device_state(), Some(DeviceState::Connecting));
            be.host_hangs = hangs.then_some(hang);
            // Long enough for the registration to reach the server. The stop asks the engine for the name
            // of the node, and that takes 500 ms without a network map.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let stop = be.down(Actor::Daemon);
            let answers = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                answer.send_replace(then);
            };
            let (stopped, ()) = tokio::join!(stop, answers);
            stopped.unwrap();
        }
        drop(hold);
        answer.send_replace(Answer::Down);
        let sent = next_build(&node, async || node.up(None).await).await;
        assert_eq!(sent, None, "{name}");
        let refused = says_refused(&*node.be.lock().await).await;
        assert_eq!(refused, then == Answer::Refusal, "{name}");
        node.end().await;
    }
}

/// What the user does wins over the key of the file, and that key does not come back after it.
#[tokio::test]
async fn a_login_of_the_user_ends_the_one_of_the_file() {
    for way in [
        "key",
        "workload identity",
        "force-reauth",
        "force-reauth in one call",
        "logout",
        "switch",
    ] {
        let (node, _server, _answer) = node_with_an_open_login("user-login").await;
        let up = async |key: Option<&str>, wif, force_reauth| {
            let opts = UpOptions {
                force_reauth,
                ..UpOptions::default()
            };
            // The engine asks the server of the identity first, and there is none.
            drive_up(&node.be, key.map(Into::into), wif, opts)
                .await
                .ok();
        };
        match way {
            "key" => up(Some("tskey-auth-USER"), None, false).await,
            "workload identity" => {
                let secret = Some("tskey-client-USER".to_owned());
                let wif = super::WifCreds::from_wire(None, secret, None, None, None);
                assert!(wif.is_some());
                up(None, wif, false).await;
            }
            "force-reauth" => up(None, None, true).await,
            "force-reauth in one call" => {
                let opts = UpOptions {
                    force_reauth: true,
                    ..UpOptions::default()
                };
                node.be.lock().await.up(None, opts).await.unwrap();
            }
            "logout" => {
                let mut be = node.be.lock().await;
                be.logout(Actor::Daemon).await.unwrap();
            }
            _ => {
                let mut be = node.be.lock().await;
                be.switch_to_empty_profile().await.unwrap();
                be.switch_profile(profile::DEFAULT_PROFILE_ID)
                    .await
                    .unwrap();
            }
        }
        let sent = next_build(&node, async || node.up(None).await).await;
        assert_ne!(sent, Some(secret_marker(B)), "{way}");
        node.end().await;
    }
}

/// A login of the user that is refused at once changes nothing, with a device and without one.
#[tokio::test]
async fn a_login_of_the_user_that_fails_keeps_the_one_of_the_file() {
    for stopped in [false, true] {
        let (node, _server, _answer) = node_with_an_open_login("user-fails").await;
        if stopped {
            down(&node).await;
        }
        let opts = UpOptions {
            expected_profile: Some("another".to_owned()),
            ..UpOptions::default()
        };
        let key = Some("tskey-auth-USER".into());
        drive_up(&node.be, key, None, opts).await.unwrap_err();
        let sent = next_build(&node, async || node.up(None).await).await;
        assert_eq!(sent, Some(secret_marker(B)), "stopped: {stopped}");
        node.end().await;
    }
}

/// The starts that nobody asks for need the key too: the reconnect of the always-on policy, and the start
/// after an engine that ended by itself. After a refusal they do without it.
#[tokio::test]
async fn the_starts_of_the_daemon_use_the_key_until_it_is_answered() {
    for refused in [false, true] {
        for way in ["reconnect", "engine ends"] {
            let name = format!("{way}, refused: {refused}");
            let (node, _server, answer) = match refused {
                true => node_with_a_refused_key("by-itself").await,
                false => node_with_an_open_login("by-itself").await,
            };
            answer.send_replace(Answer::Down);
            let sent = if way == "reconnect" {
                let armed = {
                    let mut be = node.be.lock().await;
                    be.down(Actor::Daemon).await.unwrap();
                    be.on_permitted_disconnect(Some(Duration::ZERO));
                    be.reconnect_tx.borrow().clone().expect("armed")
                };
                next_build(&node, async || reconnect_now(&node.be, &armed).await).await
            } else {
                node.be.lock().await.restarts.first_wait = SOON;
                next_build(&node, async || node.end_engine().await).await
            };
            assert_eq!(sent, (!refused).then(|| secret_marker(B)), "{name}");
            node.end().await;
        }
    }
}

/// A start at boot sends the key of the file also with a login that is still good. The login that the
/// server then confirms can be the old one, and the key is not needed any more. When that login ends, the
/// same key does not start another one, and another key does.
#[tokio::test]
async fn the_key_of_a_start_with_a_good_login_is_not_needed_later() {
    for later in [B, C] {
        let answer = watch::Sender::new(Answer::Accept);
        let tailnet = watch::Sender::new(Tailnet::default());
        let server = control_for(answer.subscribe(), tailnet.clone()).await;
        let node = Daemon::on_server("good-login", server.clone(), LONG).await;
        let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
        node.up(Some("tskey-auth-USER")).await;
        node.until("the login is on record", async |be| be.prefs.has_logged_in)
            .await;
        let at_boot = async || {
            let mut be = node.be.lock().await;
            be.stop_device().await;
            let file = serde_json::json!({
                "version": "alpha0", "ServerURL": server, "AuthKey": B, "Locked": false,
            });
            let path = use_config(&mut be, &node.dir, &file.to_string());
            let config = crate::conffile::ConfigSource::File(path);
            let config = crate::conffile::load(&config).unwrap();
            let key = be.apply_config(&config).await.unwrap();
            assert!(be.auto_start(key).await.unwrap());
        };
        assert_eq!(next_build(&node, at_boot).await, Some(secret_marker(B)));
        let state = async |wanted: DeviceState| {
            node.until("the state", async |be| {
                be.current_device_state().as_ref() == Some(&wanted)
            })
            .await;
        };
        state(DeviceState::Running).await;
        assert_eq!(set_shields(&node, true).await, None);
        state(DeviceState::Running).await;
        tailnet.send_modify(Tailnet::expire);
        state(DeviceState::Expired).await;
        let sent = reload_with(&node, &server, later).await;
        assert_eq!(sent, (later == C).then(|| secret_marker(C)));
        loops.abort();
        node.end().await;
    }
}

/// Whoever saw the state of a device can come late, when the login has another device already.
#[tokio::test]
async fn a_late_answer_of_an_old_device_does_not_count() {
    let (node, _server, _answer) = node_with_an_open_login("late").await;
    let device = async || node.be.lock().await.open_login.as_ref().unwrap().device;
    let old = device().await.unwrap();
    assert_eq!(set_shields(&node, true).await, Some(secret_marker(B)));
    let now = device().await.unwrap();
    let refused = RegistrationError::AuthRejected("no such key".into());
    let mut be = node.be.lock().await;
    for state in [DeviceState::Running, DeviceState::Failed(refused.clone())] {
        be.key_answer(old, &state);
        assert!(be.has_open_key(), "{state:?}");
    }
    be.key_answer(now, &DeviceState::Failed(refused));
    assert!(!be.has_open_key());
    be.key_answer(now, &DeviceState::Running);
    assert!(be.open_login.is_none());
    drop(be);
    node.end().await;
}

/// Neither the key nor the credentials of the server show in a debug text.
#[test]
fn a_debug_text_has_no_key() {
    let server = "https://user:password@hs.example.com".parse().unwrap();
    let login = OpenLogin::new(B.into(), KeySource::File, &server, true);
    let change = LoginChange::Read {
        login: Some(Some(login.clone())),
        renews: false,
        seen: Some(C.into()),
    };
    for text in [format!("{login:?}"), format!("{change:?}")] {
        assert!(text.contains("hs.example.com"), "{text}");
        for secret in [B, C, "password"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
