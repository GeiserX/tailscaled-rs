//! After a logout, the daemon does not log the node in again by itself, also if the system policy has a
//! `ReconnectAfter`. On a real engine, against a control server on 127.0.0.1.

use std::{future::Future as _, pin::pin, task::Poll, time::Duration};

use tailscale::DeviceState;
use tokio::sync::watch;

use super::{
    SetOptions, State,
    alwayson::Actor,
    drive_set,
    late_start_tests::{Answer, control},
    profile, reconnect_loop, reconnect_now,
    restart_tests::{Daemon, LONG},
    syspolicy,
    tests::{
        BlockedPrefs, ENV_AUTH_KEY, POLICY_AUTH_KEY, builds_of, hold_builds,
        wait_for_bring_up_in_flight,
    },
};

const OPERATOR: Actor<'_> = Actor::Operator {
    reason: Some("a test"),
};

/// A node that is logged in, with a system policy that reconnects it `after` a disconnect.
async fn managed(name: &str, after: &str) -> Daemon {
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = None);
    POLICY_AUTH_KEY.with(|k| *k.borrow_mut() = None);
    let answer = watch::Sender::new(Answer::Accept);
    let server = control(answer.subscribe()).await;
    // The server lives as long as the sender does.
    std::mem::forget(answer);
    let node = Daemon::on_server(name, server, LONG).await;
    let policy = format!(
        r#"{{"AlwaysOn.Enabled": true, "AlwaysOn.OverrideWithReason": true, "ReconnectAfter": "{after}"}}"#
    );
    node.be.lock().await.test_sys_policy = Some(syspolicy::resolve_json_for_test(&policy).unwrap());
    node.up(Some("tskey-auth-FIRST")).await;
    node.until("running", async |be| {
        be.current_device_state() == Some(DeviceState::Running)
    })
    .await;
    node.be.lock().await.record_enrolment().await.unwrap();
    node
}

fn builds(node: &Daemon) -> usize {
    let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
    builds_of(&cache).len()
}

async fn assert_logged_out(node: &Daemon, what: &str) {
    let be = node.be.lock().await;
    assert!(be.device.is_none(), "{what}: the node was started");
    assert!(be.prefs.logged_out && !be.wants_running(), "{what}");
    assert!(!be.key_path.exists(), "{what}: there is a node key again");
    assert!(!be.is_reconnect_armed(), "{what}: a reconnect is planned");
}

/// The reconnect of the policy is for a node that a user took down. Go stops its timer at a logout too.
#[tokio::test]
async fn the_policy_reconnects_after_a_down_and_not_after_a_logout() {
    for key in ["TS_AUTH_KEY", "policy", "none"] {
        for (way, back) in [("down", true), ("logout", false), ("down, logout", false)] {
            let what = format!("{key}, {way}");
            let node = managed("logout", "100ms").await;
            let reconnect = tokio::spawn(reconnect_loop(node.be.clone()));
            let given = |source| (key == source).then(|| "tskey-auth-AGAIN".to_owned());
            ENV_AUTH_KEY.with(|k| *k.borrow_mut() = given("TS_AUTH_KEY"));
            POLICY_AUTH_KEY.with(|k| *k.borrow_mut() = given("policy"));
            let before = builds(&node);
            {
                // In one step, so that the reconnect cannot come between.
                let mut be = node.be.lock().await;
                if way.contains("down") {
                    be.down(OPERATOR).await.unwrap();
                    assert!(be.is_reconnect_armed(), "{what}");
                }
                if way.contains("logout") {
                    be.logout(OPERATOR).await.unwrap();
                }
            }
            if back {
                node.until("the node is back", async |be| be.device.is_some())
                    .await;
            } else {
                tokio::time::sleep(Duration::from_millis(400)).await;
                assert_logged_out(&node, &what).await;
                assert_eq!(builds(&node), before, "{what}");
            }
            reconnect.abort();
            node.end().await;
        }
    }
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = None);
    POLICY_AUTH_KEY.with(|k| *k.borrow_mut() = None);
}

/// The timer fires while the logout has the lock. It gets its turn after the logout and must not start the
/// node then.
#[tokio::test]
async fn a_reconnect_that_is_due_during_a_logout_does_not_start_the_node() {
    let node = managed("due", "1h").await;
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some("tskey-auth-AGAIN".into()));
    let before = builds(&node);
    {
        let mut be = node.be.lock().await;
        be.down(OPERATOR).await.unwrap();
        let armed = be.reconnect_tx.borrow().clone().expect("armed");
        let mut due = pin!(reconnect_now(&node.be, &armed));
        std::future::poll_fn(|cx| {
            assert!(due.as_mut().poll(cx).is_pending(), "it waits for the lock");
            Poll::Ready(())
        })
        .await;
        be.logout(OPERATOR).await.unwrap();
        drop(be);
        due.await;
    }
    assert_logged_out(&node, "due").await;
    assert_eq!(builds(&node), before);
    node.end().await;
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = None);
}

/// The other order: the reconnect has begun and builds the engine without the lock.
#[tokio::test]
async fn a_logout_ends_a_reconnect_that_has_begun() {
    let node = managed("begun", "1h").await;
    let (armed, held) = {
        let mut be = node.be.lock().await;
        be.down(OPERATOR).await.unwrap();
        let armed = be.reconnect_tx.borrow().clone().expect("armed");
        (armed, hold_builds(&mut be).await)
    };
    let be = node.be.clone();
    let due = tokio::spawn(async move { reconnect_now(&be, &armed).await });
    wait_for_bring_up_in_flight(&node.be).await;
    node.be.lock().await.logout(OPERATOR).await.unwrap();
    drop(held);
    due.await.unwrap();
    assert_logged_out(&node, "begun").await;
    node.end().await;
}

/// A logout that fails before the node key is gone leaves the node logged in, and a `down` of before still
/// ends when the policy says. Once the key is gone the node is logged out, also if that cannot be saved.
#[tokio::test]
async fn a_logout_that_fails_keeps_the_reconnect_only_while_the_node_is_logged_in() {
    let node = managed("fails", "1h").await;
    let mut be = node.be.lock().await;
    be.down(OPERATOR).await.unwrap();
    let armed = be.reconnect_tx.borrow().clone();
    assert!(armed.is_some());
    let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
    let _ = std::fs::remove_dir_all(&cache);
    std::fs::write(&cache, "").unwrap();
    be.logout(OPERATOR).await.unwrap_err();
    assert!(be.key_path.exists() && !be.prefs.logged_out);
    assert_eq!(*be.reconnect_tx.borrow(), armed);
    std::fs::remove_file(&cache).unwrap();

    let blocked = BlockedPrefs::new(&node.dir);
    be.logout(OPERATOR).await.unwrap_err();
    blocked.unblock();
    drop(be);
    assert_logged_out(&node, "not saved").await;
    node.end().await;
}

/// As in Go, a logout also ends the exemption from the always-on policy. The next command turns "wants to
/// run" on again. Without a login, that starts nothing, and a `down` is no disconnect.
#[tokio::test]
async fn the_always_on_policy_does_not_start_a_node_that_is_logged_out() {
    let node = managed("always-on", "1h").await;
    {
        let mut be = node.be.lock().await;
        be.down(OPERATOR).await.unwrap();
        assert!(be.override_always_on);
        be.logout(OPERATOR).await.unwrap();
        assert!(!be.override_always_on);
    }
    let before = builds(&node);
    let set = SetOptions {
        shields_up: Some(true),
        ..Default::default()
    };
    drive_set(&node.be, set).await.unwrap();
    {
        let mut be = node.be.lock().await;
        assert!(be.prefs.want_running, "the policy is in force again");
        assert_eq!(be.derive_state(false), State::NeedsLogin);
        // The policy asks for a reason only from a user who disconnects the node.
        be.down(Actor::Operator { reason: None }).await.unwrap();
    }
    assert_logged_out(&node, "set, down").await;
    let mut be = node.be.lock().await;
    be.reconcile_sys_policy("test");
    assert!(be.prefs.want_running);
    be.logout(Actor::Operator { reason: None }).await.unwrap();
    drop(be);
    assert_logged_out(&node, "a second logout").await;
    assert_eq!(builds(&node), before);
    node.end().await;
}
