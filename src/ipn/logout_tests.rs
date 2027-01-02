//! After a logout, the daemon does not log the node in again by itself, also if the system policy has a
//! `ReconnectAfter`. On a real engine, against a control server on 127.0.0.1.

use std::{
    cell::RefCell,
    future::Future,
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
    time::Duration,
};

use serde_json::json;
use tailscale::{BackendState, DeviceState};
use tokio::sync::{Barrier, watch};

use super::{
    Backend, SetOptions, State, UpOptions,
    alwayson::{Actor, Reason},
    build_device, drive_set, drive_up,
    late_start_tests::{Answer, Tailnet, control_for},
    profile, reconnect_loop, reconnect_now,
    restart_tests::{Daemon, LONG},
    syspolicy,
    tests::{
        BlockedPrefs, ENV_AUTH_KEY, LogLines, POLICY_AUTH_KEY, builds_of, hold_builds,
        wait_for_bring_up_in_flight,
    },
};
use crate::localapi::{Request, Response};

const OPERATOR: Actor<'_> = Actor::Operator {
    reason: Some(Reason {
        text: "a test",
        user: Some("alice"),
    }),
};

/// What a busy host may add to a limit.
const SLOW_HOST: Duration = Duration::from_secs(2);

thread_local! {
    /// Where the next audit record waits twice after its login was checked, and before it is sent.
    static BEFORE_SEND: RefCell<Option<Arc<Barrier>>> = const { RefCell::new(None) };
}

pub(super) async fn before_send() {
    let barrier = BEFORE_SEND.with(|b| b.borrow_mut().take());
    if let Some(barrier) = barrier {
        barrier.wait().await;
        barrier.wait().await;
    }
}

/// A node that is logged in, with a system policy that reconnects it `after` a disconnect.
async fn managed(name: &str, after: &str) -> Daemon {
    managed_in(name, after, watch::Sender::default()).await
}

fn policy(after: &str) -> Option<Vec<crate::localapi::PolicySetting>> {
    let policy = format!(
        r#"{{"AlwaysOn.Enabled": true, "AlwaysOn.OverrideWithReason": true, "ReconnectAfter": "{after}"}}"#
    );
    Some(syspolicy::resolve_json_for_test(&policy).unwrap())
}

/// The same, in this tailnet.
async fn managed_in(name: &str, after: &str, tailnet: watch::Sender<Tailnet>) -> Daemon {
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = None);
    POLICY_AUTH_KEY.with(|k| *k.borrow_mut() = None);
    let answer = watch::Sender::new(Answer::Accept);
    let server = control_for(answer.subscribe(), tailnet).await;
    // The server lives as long as the sender does.
    std::mem::forget(answer);
    let node = Daemon::on_server(name, server, LONG).await;
    node.be.lock().await.test_sys_policy = policy(after);
    log_in(&node).await;
    node
}

async fn log_in(node: &Daemon) {
    node.up(Some("tskey-auth-FIRST")).await;
    node.until("running", async |be| {
        be.current_device_state() == Some(DeviceState::Running)
    })
    .await;
    node.be.lock().await.record_enrolment().await.unwrap();
}

async fn disconnect(node: &Daemon, way: &str) -> anyhow::Result<()> {
    let mut be = node.be.lock().await;
    match way {
        "down" => be.down(OPERATOR).await,
        _ => be.logout(OPERATOR).await,
    }
}

/// The result of `wait`, with the same limit as [`Daemon::until`].
async fn soon<T>(what: &str, wait: impl Future<Output = T>) -> T {
    let done = tokio::time::timeout(Duration::from_secs(40), wait).await;
    done.unwrap_or_else(|_| panic!("never: {what}"))
}

/// What is saved of the audit records.
fn unsent(node: &Daemon) -> String {
    let file = node.dir.join(tailscale::DEFAULT_AUDIT_LOG_FILENAME);
    std::fs::read_to_string(file).unwrap_or_default()
}

/// Wait until no record is left. A stop before that can cut a send that control has taken, and repeat it.
async fn all_sent(node: &Daemon) {
    node.until("the records are sent", async |_| {
        !unsent(node).contains("a test")
    })
    .await;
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

/// Let `task` run until it has to wait.
async fn step(mut task: Pin<&mut impl Future<Output = ()>>) {
    std::future::poll_fn(|cx| {
        assert!(task.as_mut().poll(cx).is_pending(), "it ended");
        Poll::Ready(())
    })
    .await;
}

/// Without a reason, the policy refuses a `down` and a `logout` of a node that runs, and nothing changes. With
/// one, the admin has the reason when the command ends, and our own log does not.
#[tokio::test]
async fn the_always_on_policy_asks_for_a_reason_to_disconnect() {
    for way in ["down", "logout"] {
        let tailnet = watch::Sender::<Tailnet>::default();
        let node = managed_in("reason", "1h", tailnet.clone()).await;
        let mut be = node.be.lock().await;
        let engine = be.device.clone().unwrap();
        let (key, before) = (std::fs::read(&be.key_path).unwrap(), builds(&node));
        for reason in [None, Some("")] {
            let reason = reason.map(Reason::from);
            let actor = Actor::Operator { reason };
            let refused = match way {
                "down" => be.down(actor).await,
                _ => be.logout(actor).await,
            };
            let refused = refused.expect_err(way).to_string();
            assert_eq!(refused, "disconnect not allowed: reason required", "{way}");
            let same = |now| std::sync::Arc::ptr_eq(now, &engine);
            assert!(be.device.as_ref().is_some_and(same), "{way}");
            assert_eq!(be.current_device_state(), Some(DeviceState::Running));
            assert_eq!(std::fs::read(&be.key_path).unwrap(), key, "{way}");
            assert!(be.wants_running() && !be.prefs.logged_out, "{way}");
            assert!(!be.override_always_on && !be.is_reconnect_armed(), "{way}");
            assert_eq!(builds(&node), before, "{way}");
        }
        drop(engine);
        drop(be);
        let logs = LogLines::default();
        {
            let _guard = logs.capture();
            disconnect(&node, way).await.unwrap();
        }
        let text = logs.text();
        assert!(text.contains("reason goes to the admin"), "{way}: {text}");
        assert!(!text.contains("a test"), "{way}: {text}");
        let mut records = tailnet.borrow().audit.clone();
        // The stop can repeat the send that it cuts.
        records.dedup();
        assert_eq!(records.len(), 1, "{way}: {records:?}");
        assert_eq!(records[0]["Action"], "DISCONNECT_NODE");
        let details = records[0]["Details"].as_str().unwrap();
        let end = r#" is being disconnected by "alice": a test"#;
        assert!(details.ends_with(end), "{way}: {details}");
        assert!(!unsent(&node).contains("a test"), "{way}");
        node.end().await;
    }
}

/// While control takes no records, a `down` keeps the record for the next start. A `logout` ends the login
/// that the record is about, and the next login can be in another tailnet, so the record is deleted.
#[tokio::test]
async fn a_reason_that_is_not_sent_waits_for_the_same_login() {
    for way in ["down", "logout"] {
        let tailnet = watch::Sender::<Tailnet>::default();
        tailnet.send_modify(|tailnet| tailnet.audit_status = Some(503));
        let node = managed_in("unsent", "1h", tailnet.clone()).await;
        disconnect(&node, way).await.unwrap();
        assert_eq!(unsent(&node).contains("a test"), way == "down", "{way}");

        tailnet.send_modify(|tailnet| tailnet.audit_status = None);
        log_in(&node).await;
        all_sent(&node).await;
        // The stop sends what is left, so after it the count is final.
        node.be.lock().await.down(Actor::Daemon).await.unwrap();
        let sent = usize::from(way == "down");
        assert_eq!(tailnet.borrow().audit.len(), sent, "{way}");
        assert!(!unsent(&node).contains("a test"), "{way}");
        node.end().await;
    }
}

/// A login can end without a logout, and then the next one can be in another tailnet, whose admin must not get
/// the record. It is deleted. If it is the same user again, the admin gets it, also after a restart.
#[tokio::test]
async fn a_reason_that_is_not_sent_is_not_for_the_admin_of_another_login() {
    for (way, other_account) in [
        ("restart", false),
        ("the key expires", false),
        ("the key expires", true),
        ("the node is removed", true),
        ("forced login", true),
        ("no key file", true),
        ("another server", true),
    ] {
        let name = format!("{way}, another account: {other_account}");
        let tailnet = watch::Sender::<Tailnet>::default();
        tailnet.send_modify(|tailnet| tailnet.audit_status = Some(503));
        let node = managed_in("account", "1h", tailnet.clone()).await;
        disconnect(&node, "down").await.unwrap();
        assert!(unsent(&node).contains("a test"), "{name}");

        tailnet.send_modify(|tailnet| {
            tailnet.audit_status = None;
            tailnet.other_account = other_account;
            match way {
                "the key expires" => tailnet.expire(),
                "the node is removed" => tailnet.remove(),
                _ => {}
            }
        });
        let mut now = tailnet.clone();
        let mut opts = UpOptions::default();
        let answer = watch::Sender::new(Answer::Accept);
        {
            let mut be = node.be.lock().await;
            match way {
                "restart" => {
                    *be = Backend::load(&node.dir).await.unwrap();
                    be.test_sys_policy = policy("1h");
                }
                "forced login" => opts.force_reauth = true,
                "no key file" => std::fs::remove_file(&be.key_path).unwrap(),
                "another server" => {
                    now = watch::Sender::default();
                    let server = control_for(answer.subscribe(), now.clone()).await;
                    opts.control_url = Some(server);
                }
                _ => {}
            }
        }
        let key = (way != "restart").then(|| "tskey-auth-SECOND".into());
        drive_up(&node.be, key, None, opts).await.unwrap();
        all_sent(&node).await;
        let login = {
            let be = node.be.lock().await;
            be.device.as_ref().unwrap().self_node().await.unwrap()
        };
        // The first node of each server has the same id.
        let second = other_account && way != "another server";
        let id = if second { "node2" } else { "node1" };
        assert_eq!(login.stable_id.0, id, "{name}");
        let sent = now.borrow().audit.len();
        assert_eq!(sent, usize::from(!other_account), "{name}");
        // A new reason is for the new admin.
        disconnect(&node, "down").await.unwrap();
        assert!(now.borrow().audit.len() > sent, "{name}");
        node.end().await;
    }
}

/// The ids that control gives in its network map, before and after a new login of the profile.
#[tokio::test]
async fn a_reason_that_is_not_sent_needs_the_same_ids_or_the_same_key() {
    let no_id = json!({"StableID": ""});
    let tailnet_id = |id: &str| json!({"StableTailnetID": id});
    for (before, after, new_key, sent) in [
        // A server without stable ids: only the key says which login it is.
        (no_id.clone(), no_id.clone(), false, true),
        (no_id.clone(), no_id, true, false),
        // The ids of the nodes of two tailnets can be the same.
        (tailnet_id("t1"), tailnet_id("t1"), true, true),
        (tailnet_id("t1"), tailnet_id("t2"), true, false),
    ] {
        let name = format!("{before} {after}, new key: {new_key}");
        let tailnet = watch::Sender::<Tailnet>::default();
        tailnet.send_modify(|tailnet| {
            tailnet.audit_status = Some(503);
            tailnet.map = json!({"Node": before});
        });
        let node = managed_in("ids", "1h", tailnet.clone()).await;
        disconnect(&node, "down").await.unwrap();
        assert!(unsent(&node).contains("a test"), "{name}");
        tailnet.send_modify(|tailnet| {
            tailnet.audit_status = None;
            tailnet.map = json!({"Node": after});
            if new_key {
                tailnet.expire();
            }
        });
        log_in(&node).await;
        all_sent(&node).await;
        assert_eq!(tailnet.borrow().audit.len(), usize::from(sent), "{name}");
        node.end().await;
    }
}

/// A node starts with the network map of its last run while control wants a new login. The record waits for that
/// login, and the wait is not a try: after some tries the engine deletes a record.
#[tokio::test]
async fn a_reason_waits_for_a_login_without_using_up_its_tries() {
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::<Tailnet>::default();
    tailnet.send_modify(|tailnet| {
        tailnet.audit_status = Some(503);
        tailnet.map = json!({"Node": {"CapMap": {"cache-network-maps": null}}});
    });
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("tries", server, LONG).await;
    node.be.lock().await.test_sys_policy = policy("1h");
    log_in(&node).await;
    disconnect(&node, "down").await.unwrap();
    let before = unsent(&node);
    assert!(before.contains("a test"));

    tailnet.send_modify(|tailnet| {
        tailnet.audit_status = None;
        tailnet.expire();
    });
    answer.send_replace(Answer::LoginUrl(1));
    let mut node = node;
    for restart in [false, true] {
        if restart {
            // The stop of a node that waits is not a try either.
            node.be.lock().await.down(Actor::Daemon).await.unwrap();
            assert_eq!(unsent(&node), before, "after a stop");
            // This start also has the old network map, before control has answered.
            let id = profile::DEFAULT_PROFILE_ID;
            let cache = profile::profile_netmap_cache_dir(&node.dir, id);
            assert!(cache.join("netmap.json").is_file());
            let mut be = Backend::load(&node.dir).await.unwrap();
            be.test_sys_policy = policy("1h");
            node.be = std::sync::Arc::new(tokio::sync::Mutex::new(be));
        }
        node.up(None).await;
        node.until("control wants a login", async |be| {
            matches!(be.current_device_state(), Some(DeviceState::NeedsLogin(_)))
        })
        .await;
        // The engine's first try comes at the start, and the next one after a tenth of a second.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(unsent(&node), before, "restart: {restart}");
    }
    answer.send_replace(Answer::Accept);
    all_sent(&node).await;
    assert_eq!(tailnet.borrow().audit.len(), 1);
    node.end().await;
}

/// A `down` while no engine runs, such as after a failed start, also if this login was never recorded.
#[tokio::test]
async fn a_reason_of_a_down_without_an_engine_goes_to_the_server_of_the_settings() {
    for (has_logged_in, recorded) in [
        (true, None),
        (false, None),
        (false, Some("")),
        (true, Some("")),
    ] {
        let name = format!("{has_logged_in}, {recorded:?}");
        let tailnet = watch::Sender::<Tailnet>::default();
        let node = managed_in("no-engine", "1h", tailnet.clone()).await;
        {
            let mut be = node.be.lock().await;
            be.stop_device().await;
            be.prefs.has_logged_in = has_logged_in;
            be.prefs.login_server = recorded.map(String::from);
            assert!(be.wants_running(), "{name}");
            be.down(OPERATOR).await.unwrap();
        }
        assert!(unsent(&node).contains("a test"), "{name}");
        assert!(tailnet.borrow().audit.is_empty(), "{name}");
        log_in(&node).await;
        all_sent(&node).await;
        assert_eq!(tailnet.borrow().audit.len(), 1, "{name}");
        node.end().await;
    }
}

/// Everything that a `down` with a reason waits for is inside one limit: here control does not answer about the
/// record, and then the engine does not end. With a limit for each, it would take three seconds longer.
#[tokio::test]
async fn a_down_has_one_limit_for_the_reason_and_the_engine() {
    let tailnet = watch::Sender::<Tailnet>::default();
    tailnet.send_modify(|tailnet| tailnet.hold_audit = true);
    let node = managed_in("limit", "1h", tailnet.clone()).await;
    let (_hangs, hang) = watch::channel(());
    let mut be = node.be.lock().await;
    be.host_hangs = Some(hang);
    let begun = std::time::Instant::now();
    be.down(OPERATOR).await.unwrap();
    let took = begun.elapsed();
    let limit = super::SHUTDOWN_TIMEOUT;
    assert!(took >= limit, "the engine ended: {took:?}");
    assert!(took < limit + SLOW_HOST, "{took:?}");
    assert_eq!(tailnet.borrow().audit_asked, 1);
    drop(be);
    node.end().await;
}

/// While `up --force-reauth` waits for the user, the old login still works. So a logout sends the reason.
#[tokio::test]
async fn a_logout_during_a_new_login_sends_the_reason() {
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::<Tailnet>::default();
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("relogin", server, LONG).await;
    node.be.lock().await.test_sys_policy = policy("1h");
    log_in(&node).await;
    answer.send_replace(Answer::LoginUrl(1));
    let opts = UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    drive_up(&node.be, None, None, opts).await.unwrap();
    node.until("the login waits for the user", async |be| {
        matches!(be.current_device_state(), Some(DeviceState::NeedsLogin(_)))
    })
    .await;
    disconnect(&node, "logout").await.unwrap();
    assert!(!tailnet.borrow().audit.is_empty());
    node.end().await;
}

/// The logout itself comes only after the record: control does not take one from a node that is logged out.
#[tokio::test]
async fn a_logout_waits_until_control_has_the_reason() {
    let tailnet = watch::Sender::<Tailnet>::default();
    let node = managed_in("slow-record", "1h", tailnet.clone()).await;
    tailnet.send_modify(|tailnet| tailnet.audit_takes = Duration::from_millis(700));
    disconnect(&node, "logout").await.unwrap();
    assert!(!tailnet.borrow().audit.is_empty());
    node.end().await;
}

/// The old login of a node that waits for a new one can expire. Control refuses its records then, and the engine
/// deletes what control refuses, so the record waits for the new login.
#[tokio::test]
async fn a_reason_is_not_sent_with_a_key_that_expired_during_a_new_login() {
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::<Tailnet>::default();
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("expired", server, LONG).await;
    node.be.lock().await.test_sys_policy = policy("1h");
    log_in(&node).await;
    answer.send_replace(Answer::LoginUrl(1));
    let opts = UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    drive_up(&node.be, None, None, opts).await.unwrap();
    node.until("the login waits for the user", async |be| {
        matches!(be.current_device_state(), Some(DeviceState::NeedsLogin(_)))
    })
    .await;
    tailnet.send_modify(Tailnet::expire);
    node.until("the node knows that its key expired", async |be| {
        let node = be.device.as_ref().unwrap().self_node().await;
        node.is_ok_and(|node| node.key_expired(chrono::Utc::now()))
    })
    .await;
    disconnect(&node, "down").await.unwrap();
    assert!(unsent(&node).contains("a test"));
    answer.send_replace(Answer::Accept);
    log_in(&node).await;
    all_sent(&node).await;
    assert_eq!(tailnet.borrow().audit.len(), 1);
    node.end().await;
}

/// An admin removes the node while it waits for the user to log in again. The engine still has the old node, and
/// control refuses its records, so none goes out.
#[tokio::test]
async fn a_reason_is_not_sent_by_a_node_that_was_removed() {
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::<Tailnet>::default();
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("removed", server, LONG).await;
    node.be.lock().await.test_sys_policy = policy("1h");
    log_in(&node).await;
    answer.send_replace(Answer::LoginUrl(1));
    let opts = UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    drive_up(&node.be, None, None, opts).await.unwrap();
    node.until("the login waits for the user", async |be| {
        matches!(be.current_device_state(), Some(DeviceState::NeedsLogin(_)))
    })
    .await;
    tailnet.send_modify(|tailnet| tailnet.no_map = true);
    let device = node.be.lock().await.device.clone().unwrap();
    node.until("the node knows that it was removed", async |_| {
        let status = device.status().await.unwrap();
        status.backend_state == BackendState::NeedsLogin
    })
    .await;
    device.self_node().await.expect("the old node");
    drop(device);
    disconnect(&node, "down").await.unwrap();
    assert!(unsent(&node).contains("a test"));
    assert_eq!(tailnet.borrow().audit_asked, 0);
    node.end().await;
}

/// Log the running node in again in place, and wait until the engine has the key of the new login.
async fn log_in_again(node: &Daemon) {
    let device = node.be.lock().await.device.clone().unwrap();
    let key = || device.watch_key_state().borrow().node_key.public_key();
    let old = key();
    let opts = UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    // With an auth key it would be a new engine.
    drive_up(&node.be, None, None, opts).await.unwrap();
    node.until("the new login", async |be| {
        let same = be
            .device
            .as_ref()
            .is_some_and(|now| Arc::ptr_eq(now, &device));
        assert!(same, "a new engine");
        key() != old
    })
    .await;
}

/// A record whose login was right when it was checked does not go out with a new one. While control has sent no
/// network map for the new login, nobody knows whose it is: the record waits, and that is not a try.
#[tokio::test]
async fn a_login_between_the_check_and_the_send_does_not_get_the_reason() {
    for other_account in [true, false] {
        let name = format!("another account: {other_account}");
        let tailnet = watch::Sender::<Tailnet>::default();
        tailnet.send_modify(|tailnet| tailnet.audit_status = Some(503));
        let node = managed_in("between", "1h", tailnet.clone()).await;
        disconnect(&node, "down").await.unwrap();
        let before = unsent(&node);
        assert!(before.contains("a test"), "{name}");

        let asked = tailnet.borrow().audit_asked;
        let barrier = Arc::new(Barrier::new(2));
        BEFORE_SEND.with(|b| *b.borrow_mut() = Some(barrier.clone()));
        tailnet.send_modify(|tailnet| tailnet.audit_status = None);
        node.up(None).await;
        soon("the first look at the login", barrier.wait()).await;
        tailnet.send_modify(|tailnet| {
            tailnet.other_account = other_account;
            tailnet.hold_maps = true;
        });
        log_in_again(&node).await;
        soon("the send", barrier.wait()).await;
        // Longer than the time between two looks.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(unsent(&node), before, "{name}");
        assert_eq!(tailnet.borrow().audit_asked, asked, "{name}");

        tailnet.send_modify(|tailnet| tailnet.hold_maps = false);
        all_sent(&node).await;
        let sent = tailnet.borrow().audit.len();
        assert_eq!(sent, usize::from(!other_account), "{name}");
        node.end().await;
    }
}

/// The new login comes while control takes the record. It went out with the old key, so the old admin gets it, and
/// nobody gets it again.
#[tokio::test]
async fn a_login_during_a_send_leaves_the_reason_with_the_old_one() {
    let tailnet = watch::Sender::<Tailnet>::default();
    tailnet.send_modify(|tailnet| tailnet.audit_status = Some(503));
    let node = managed_in("during", "1h", tailnet.clone()).await;
    disconnect(&node, "down").await.unwrap();
    assert!(unsent(&node).contains("a test"));
    let asked = tailnet.borrow().audit_asked;
    tailnet.send_modify(|tailnet| {
        tailnet.audit_status = None;
        tailnet.hold_audit = true;
        tailnet.other_account = true;
    });
    node.up(None).await;
    let mut control = tailnet.subscribe();
    let begun = control.wait_for(|tailnet| tailnet.audit_asked > asked);
    drop(soon("control has the record", begun).await.unwrap());
    let old = {
        let be = node.be.lock().await;
        let device = be.device.as_ref().unwrap();
        device.watch_key_state().borrow().node_key.public_key()
    };
    log_in_again(&node).await;
    tailnet.send_modify(|tailnet| tailnet.hold_audit = false);
    all_sent(&node).await;
    {
        let tailnet = tailnet.borrow();
        let keys = tailnet.audit.iter().map(|record| &record["NodeKey"]);
        assert!(keys.eq([&json!(old.to_string())]), "{:?}", tailnet.audit);
        assert_eq!(tailnet.audit_asked, asked + 1);
    }
    node.end().await;
}

/// The records could not be read when the node started. A disconnect tries again, and the admin gets the reason.
#[tokio::test]
async fn a_logout_sends_the_reason_also_if_the_start_could_not() {
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::<Tailnet>::default();
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("no-start", server, LONG).await;
    node.be.lock().await.test_sys_policy = policy("1h");
    let file = node.dir.join(tailscale::DEFAULT_AUDIT_LOG_FILENAME);
    std::fs::create_dir(&file).unwrap();
    log_in(&node).await;
    std::fs::remove_dir(&file).unwrap();
    disconnect(&node, "logout").await.unwrap();
    assert!(!tailnet.borrow().audit.is_empty());
    node.end().await;
}

/// A control server that does not answer does not hold up a `down` for long, and the record waits.
#[tokio::test]
async fn a_server_that_never_answers_does_not_hold_up_a_down() {
    let tailnet = watch::Sender::<Tailnet>::default();
    let node = managed_in("silent", "1h", tailnet.clone()).await;
    tailnet.send_modify(|tailnet| tailnet.silent = true);
    let begun = std::time::Instant::now();
    disconnect(&node, "down").await.unwrap();
    let took = begun.elapsed();
    assert!(took < super::SHUTDOWN_TIMEOUT + SLOW_HOST, "{took:?}");
    assert!(unsent(&node).contains("a test"));
    node.end().await;
}

/// From the request on the socket to the control server: with the name of the user, and without the text in
/// our log.
#[tokio::test]
async fn the_admin_gets_the_reason_of_a_request_with_the_name_of_the_user() {
    for way in ["down", "logout"] {
        let tailnet = watch::Sender::<Tailnet>::default();
        let node = managed_in("request", "1h", tailnet.clone()).await;
        let uid = rustix::process::getuid().as_raw();
        let reason = Some("a test".into());
        let request = match way {
            "down" => Request::Down { reason },
            _ => Request::Logout { reason },
        };
        let logs = LogLines::default();
        {
            let _guard = logs.capture();
            tracing::info!(?request, "request");
            let access = crate::auth::Access::ReadWrite;
            let answer = crate::server::dispatch(request, access, Some(uid), &node.be).await;
            assert!(matches!(answer, Response::Ok { .. }), "{answer:?}");
        }
        let text = logs.text();
        assert!(text.contains("requested with a reason"), "{way}: {text}");
        assert!(!text.contains("a test"), "{way}: {text}");
        let user = crate::sys::user_name(uid).unwrap();
        let end = format!(" is being disconnected by {user:?}: a test");
        let record = tailnet.borrow().audit[0].clone();
        let details = record["Details"].as_str().unwrap();
        assert!(details.ends_with(&end), "{way}: {details}");
        node.end().await;
    }
}

/// The error of a file that is no valid JSON quotes it, and the file has what users wrote.
#[tokio::test]
async fn a_damaged_file_of_records_does_not_show_its_contents() {
    let logs = LogLines::default();
    let _guard = logs.capture();
    let node = managed("damaged", "1h").await;
    let file = node.dir.join(tailscale::DEFAULT_AUDIT_LOG_FILENAME);
    node.be.lock().await.down(Actor::Daemon).await.unwrap();
    for damaged in [r#"{"k": "a test"}"#, r#"{"k": [{"details": "a test"#] {
        std::fs::write(&file, damaged).unwrap();
        log_in(&node).await;
        let refused = disconnect(&node, "down").await.unwrap_err();
        let refused = format!("{refused:#}");
        let end = format!(
            "the file {} is damaged",
            tailscale::DEFAULT_AUDIT_LOG_FILENAME
        );
        assert!(refused.ends_with(&end), "{refused}");
        node.be.lock().await.down(Actor::Daemon).await.unwrap();
    }
    let text = logs.text();
    assert!(text.contains("is damaged"), "{text}");
    assert!(!text.contains("a test"), "{text}");
    node.end().await;
}

/// The admin asked for a reason, so without the record there is no disconnect.
#[tokio::test]
async fn a_reason_that_cannot_be_saved_refuses_the_disconnect() {
    for way in ["down", "logout"] {
        let node = managed("unsaved", "1h").await;
        let file = node.dir.join(tailscale::DEFAULT_AUDIT_LOG_FILENAME);
        std::fs::create_dir(&file).unwrap();
        let refused = disconnect(&node, way).await.expect_err(way);
        let start = "disconnect not allowed: cannot save the reason for the admin: ";
        assert!(format!("{refused:#}").starts_with(start), "{refused:#}");
        let be = node.be.lock().await;
        assert!(be.wants_running() && be.key_path.exists(), "{way}");
        assert_eq!(be.current_device_state(), Some(DeviceState::Running));
        drop(be);
        node.end().await;
    }
}

/// Without an engine, the key file says whose login it is. If it cannot be read, no login would send the record. A
/// `logout` ends that login, so it goes on.
#[cfg(unix)]
#[tokio::test]
async fn a_key_that_cannot_be_read_refuses_a_down_and_not_a_logout() {
    use std::os::unix::fs::PermissionsExt as _;
    let node = managed("unreadable-key", "1h").await;
    let mut be = node.be.lock().await;
    be.stop_device().await;
    let (key, aside) = (be.key_path.clone(), node.dir.join("aside"));
    std::fs::rename(&key, &aside).unwrap();
    // No user can read this as a file, root neither.
    std::fs::create_dir(&key).unwrap();
    let refused = format!("{:#}", be.down(OPERATOR).await.unwrap_err());
    let start = "disconnect not allowed: cannot save the reason for the admin: reading ";
    assert!(refused.starts_with(start), "{refused}");
    assert!(be.wants_running());
    assert_eq!(unsent(&node), "");

    std::fs::remove_dir(&key).unwrap();
    std::fs::rename(&aside, &key).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o000)).unwrap();
    be.logout(OPERATOR).await.unwrap();
    drop(be);
    assert_logged_out(&node, "logout").await;
    assert!(!unsent(&node).contains("a test"));
    node.end().await;
}

/// A node that is not connected cannot send the record, so a `down` does not wait for it. The same login sends it
/// when it connects.
#[tokio::test]
async fn a_down_of_a_node_that_is_not_connected_does_not_wait_to_send_the_reason() {
    let answer = watch::Sender::new(Answer::Hold);
    let tailnet = watch::Sender::<Tailnet>::default();
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("offline", server, LONG).await;
    {
        let mut be = node.be.lock().await;
        let pending = be.begin_up(UpOptions::default(), None).await.unwrap();
        let built = build_device(&pending, None).await.unwrap();
        be.finish_up(pending, Ok(built)).await.unwrap();
        be.test_sys_policy = policy("1h");
        let begun = std::time::Instant::now();
        be.down(OPERATOR).await.unwrap();
        let took = begun.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}");
    }
    assert!(unsent(&node).contains("a test"));
    assert!(tailnet.borrow().audit.is_empty());

    answer.send_replace(Answer::Accept);
    log_in(&node).await;
    all_sent(&node).await;
    assert_eq!(tailnet.borrow().audit.len(), 1);
    node.end().await;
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

/// The logout comes while [`reconnect_loop`] sleeps on the timer of a `down`. Without the logout, the node comes
/// back when the same time is over.
#[tokio::test]
async fn a_logout_ends_the_timer_that_the_reconnect_waits_for() {
    for logout in [false, true] {
        let node = managed("waits", "1h").await;
        ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some("tskey-auth-AGAIN".into()));
        let before = builds(&node);
        let mut reconnect = pin!(reconnect_loop(node.be.clone()));
        step(reconnect.as_mut()).await;
        node.be.lock().await.down(OPERATOR).await.unwrap();
        // The loop takes the timer, and sleeps.
        step(reconnect.as_mut()).await;
        if logout {
            node.be.lock().await.logout(OPERATOR).await.unwrap();
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(3601)).await;
        tokio::time::resume();
        if logout {
            let waited = tokio::time::timeout(Duration::from_millis(400), reconnect).await;
            assert!(waited.is_err(), "the loop ended");
            assert_logged_out(&node, "waits").await;
            assert_eq!(builds(&node), before);
        } else {
            tokio::select! {
                () = reconnect => panic!("the loop ended"),
                () = node.until("the node is back", async |be| be.device.is_some()) => {}
            }
        }
        node.end().await;
    }
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = None);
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
        // It waits for the lock.
        step(due.as_mut()).await;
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
