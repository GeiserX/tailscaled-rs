//! The daemon starts a node again whose engine ended by itself, or whose own start failed. On a real
//! engine, against a control server on 127.0.0.1.

use std::{path::PathBuf, sync::Arc, time::Duration};

use tokio::sync::{Mutex, watch};

use super::{
    Backend, SetOptions, UpOptions, WARN_ENGINE_ENDED, WARN_NODE_NOT_STARTED, WARN_STARTS_AGAIN,
    alwayson::Actor,
    auto_start::Shared,
    drive_auto_start, drive_reload_config, drive_set, drive_switch_profile, drive_up,
    late_start_tests::{Answer, control, control_with_map},
    profile, restart_loop,
    tests::{
        ENV_AUTH_KEY, ENV_CLIENT_SECRET, backend_for, backend_with_work, block_builds, builds_of,
        recorded_builds, secret_marker, use_config,
    },
};

/// A daemon with its restart task.
struct Daemon {
    be: Shared,
    dir: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Daemon {
    fn new(be: Backend, dir: PathBuf) -> Self {
        let be = Arc::new(Mutex::new(be));
        let task = tokio::spawn(restart_loop(be.clone()));
        Self { be, dir, task }
    }

    /// On a control server that answers with `answer`.
    async fn on(name: &str, answer: &watch::Sender<Answer>, first_wait: Duration) -> Self {
        Self::on_server(name, control(answer.subscribe()).await, first_wait).await
    }

    async fn on_server(name: &str, server: String, first_wait: Duration) -> Self {
        let dir =
            std::env::temp_dir().join(format!("tailnetd-again-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = backend_for(&dir);
        be.prefs.control_url = Some(server);
        be.restarts.first_wait = first_wait;
        Self::new(be, dir)
    }

    async fn up(&self, key: Option<&str>) {
        let key = key.map(secrecy::SecretString::from);
        drive_up(&self.be, key, None, UpOptions::default())
            .await
            .unwrap();
    }

    async fn until(&self, what: &str, is: impl AsyncFn(&Backend) -> bool) {
        let seen = async {
            while !is(&*self.be.lock().await).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let seen = tokio::time::timeout(Duration::from_secs(40), seen).await;
        seen.unwrap_or_else(|_| panic!("never: {what}"));
    }

    async fn until_running(&self, recorded: bool) {
        self.until("running", async |be| {
            be.status().await.self_ipv4.is_some() && (be.is_enrolled() || !recorded)
        })
        .await;
    }

    /// The engine ends, and nobody asked the daemon for it. Returns when the daemon has seen it.
    async fn end_engine(&self) {
        let dev = self.be.lock().await.device.clone().unwrap();
        dev.stop();
        self.until("the daemon takes the ended engine down", async |be| {
            be.device.as_ref().is_none_or(|now| !Arc::ptr_eq(now, &dev))
        })
        .await;
    }

    async fn builds(&self) -> usize {
        let be = self.be.lock().await;
        builds_of(&profile::profile_netmap_cache_dir(
            &self.dir,
            &be.current_profile,
        ))
        .len()
    }

    async fn end(self) {
        self.task.abort();
        self.be.lock().await.stop_device().await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const SOON: Duration = Duration::from_millis(50);
/// Long enough that it does not end during a test.
const LONG: Duration = Duration::from_secs(3600);

/// The new start uses the login of a node that has one. A node that had not logged in yet makes the
/// choice of the start before it again, and one that a user started the choice of a start at boot.
#[tokio::test]
async fn a_node_starts_again_when_its_engine_ends() {
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some("tskey-auth-ENV".into()));
    let (file, env) = ("tskey-auth-FILE", "tskey-auth-ENV");
    // Without the loop that records a login, the daemon still has the auth key of a node that is up.
    for (by_user, accepted, recorded, again) in [
        (true, true, true, None),
        (false, true, true, None),
        (false, true, false, None),
        (true, false, true, Some(env)),
        (false, false, true, Some(file)),
    ] {
        let name = format!("by a user: {by_user}, accepted: {accepted}, recorded: {recorded}");
        let first = if accepted {
            Answer::Accept
        } else {
            Answer::Down
        };
        let answer = watch::Sender::new(first);
        let node = Daemon::on("ends", &answer, SOON).await;
        let enrolment = recorded.then(|| tokio::spawn(super::enrolment_loop(node.be.clone())));
        if by_user {
            node.up(Some("tskey-auth-USER")).await;
        } else {
            let mut be = node.be.lock().await;
            be.prefs.want_running = true;
            assert!(be.auto_start(Some(file.into())).await.unwrap());
        }
        if accepted {
            node.until_running(recorded).await;
        }
        let before = node.builds().await;
        node.end_engine().await;
        node.until("a new device", async |be| be.device.is_some())
            .await;
        answer.send_replace(Answer::Accept);
        node.until_running(recorded).await;
        let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
        let builds = builds_of(&cache);
        assert_eq!(builds.len(), before + 1, "{name}");
        assert_eq!(builds.last().unwrap().1, again.map(secret_marker), "{name}");
        assert_eq!(node.be.lock().await.failed_start_health(), None, "{name}");
        enrolment.inspect(|task| task.abort());
        node.end().await;
    }
}

/// The auth key of the environment is for the first login. A node that has logged in never gets it for a
/// new device, also if the login has expired on the server: then an admin wants a new login. Before the
/// first login, each start needs the key. After the end of a login, a reload uses a new key of the config
/// file.
#[tokio::test]
async fn only_a_node_without_a_login_uses_the_key_of_the_environment() {
    let (key, secret) = ("tskey-auth-ENV", "tskey-client-ENV");
    let of_the_file = "tskey-auth-FILE";
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some(key.into()));
    for (login, expired) in [(false, false), (true, false), (true, true)] {
        for way in [
            "set",
            "reload",
            "reload with the same key",
            "reload without a key",
            "down, up",
            "engine ends",
        ] {
            let name = format!("{way}, login: {login}, expired: {expired}");
            // The engine asks an OAuth server for a key before the first registration.
            ENV_CLIENT_SECRET.with(|s| *s.borrow_mut() = login.then(|| secret.into()));
            let answer = watch::Sender::new(if login { Answer::Accept } else { Answer::Down });
            let map = if expired {
                serde_json::json!({"Node": {"KeyExpiry": "2020-01-01T00:00:00Z"}})
            } else {
                serde_json::json!({})
            };
            let server = control_with_map(answer.subscribe(), map).await;
            let node = Daemon::on_server("env-key", server.clone(), SOON).await;
            let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
            let mut file = serde_json::json!({
                "version": "alpha0", "ServerURL": server, "Locked": false, "ShieldsUp": true,
                "AuthKey": of_the_file,
            });
            {
                let mut be = node.be.lock().await;
                let path = use_config(&mut be, &node.dir, &file.to_string());
                if way.starts_with("reload ") {
                    let config = crate::conffile::ConfigSource::File(path);
                    let config = crate::conffile::load(&config).unwrap();
                    be.apply_config(&config).await.unwrap();
                }
                if way == "reload without a key" {
                    file.as_object_mut().unwrap().remove("AuthKey");
                    use_config(&mut be, &node.dir, &file.to_string());
                }
            }
            node.up(Some("tskey-auth-USER")).await;
            if login {
                node.until("the login is on record", async |be| be.prefs.has_logged_in)
                    .await;
            }
            if expired {
                node.until("the login has expired", async |be| {
                    be.current_device_state() == Some(tailscale::DeviceState::Expired)
                })
                .await;
            }
            let before = node.builds().await;
            let mut note = None;
            match way {
                "set" => {
                    let shields = SetOptions {
                        shields_up: Some(true),
                        ..SetOptions::default()
                    };
                    drive_set(&node.be, shields).await.unwrap();
                }
                "reload" | "reload with the same key" | "reload without a key" => {
                    let done = super::drive_reload_config_with_note(&node.be).await;
                    note = done.unwrap().unwrap().1;
                }
                "down, up" => {
                    node.be.lock().await.down(Actor::Daemon).await.unwrap();
                    node.up(None).await;
                }
                _ => {
                    node.end_engine().await;
                    node.until("a new device", async |be| be.device.is_some())
                        .await;
                }
            }
            let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
            node.until("a new build", async |_| builds_of(&cache).len() > before)
                .await;
            let builds = &recorded_builds(&cache)[before..];
            assert_eq!(builds.len(), 1, "{name}");
            let sent = match (way, login, expired) {
                ("reload" | "reload with the same key", false, _) | ("reload", _, true) => {
                    Some(of_the_file)
                }
                (_, false, _) => Some(key),
                _ => None,
            };
            assert_eq!(builds[0].authkey, sent.map(secret_marker), "{name}");
            if sent.is_none() {
                assert_eq!(builds[0].client_secret, None, "{name}");
            }
            let kept = expired && way.starts_with("reload ");
            assert_eq!(note.is_some(), kept, "{name}: {note:?}");
            if kept {
                // The new device never runs, so it still has the choice of the reload.
                node.end_engine().await;
                node.until("one more build", async |_| {
                    builds_of(&cache).len() > before + 1
                })
                .await;
                assert_eq!(builds_of(&cache).last().unwrap().1, None, "{name}");
            }
            enrolment.abort();
            node.end().await;
        }
    }
    ENV_CLIENT_SECRET.with(|s| *s.borrow_mut() = None);
}

/// The next build after a reload of the config file with this server and key: which key it got.
async fn reload_with(node: &Daemon, server: &str, key: &str) -> Option<u64> {
    let file = serde_json::json!({ "version": "alpha0", "ServerURL": server, "AuthKey": key });
    use_config(&mut *node.be.lock().await, &node.dir, &file.to_string());
    let before = node.builds().await;
    drive_reload_config(&node.be).await.unwrap();
    let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
    node.until("a new device", async |be| {
        builds_of(&cache).len() > before && be.device.is_some()
    })
    .await;
    builds_of(&cache).last().unwrap().1
}

/// A node on a server that ends each login at once.
async fn node_with_an_expired_login(
    name: &str,
    answer: &watch::Sender<Answer>,
) -> (Daemon, String) {
    let map = serde_json::json!({"Node": {"KeyExpiry": "2020-01-01T00:00:00Z"}});
    let server = control_with_map(answer.subscribe(), map).await;
    let node = Daemon::on_server(name, server.clone(), LONG).await;
    let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
    node.up(Some("tskey-auth-USER")).await;
    node.until("the login has expired and is on record", async |be| {
        be.prefs.has_logged_in && be.current_device_state() == Some(tailscale::DeviceState::Expired)
    })
    .await;
    enrolment.abort();
    (node, server)
}

/// While the server has not answered the new login, another reload does not go back to the login that has
/// ended, and a retry does not either.
#[tokio::test]
async fn a_second_reload_keeps_the_new_key_of_a_login_that_is_not_done() {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login("renewing", &answer).await;
    answer.send_replace(Answer::Down);
    for key in ["tskey-auth-B", "tskey-auth-B", "tskey-auth-C"] {
        let sent = reload_with(&node, &server, key).await;
        assert_eq!(sent, Some(secret_marker(key)), "{key}");
        let be = node.be.lock().await;
        let Some(super::StartKey::NewLogin(kept)) = &be.retry_key else {
            panic!("{key}: forgotten");
        };
        assert_eq!(secrecy::ExposeSecret::expose_secret(kept), key);
    }

    // The server takes the login and ends it at once. The same key does not start another one.
    answer.send_replace(Answer::Accept);
    node.until("the new login has ended too", async |be| {
        be.current_device_state() == Some(tailscale::DeviceState::Expired)
    })
    .await;
    assert_eq!(reload_with(&node, &server, "tskey-auth-C").await, None);
    node.end().await;
}

/// A refusal of another server says nothing about the login on the server of before.
#[tokio::test]
async fn a_refusal_of_another_server_does_not_end_the_login() {
    let answer = watch::Sender::new(Answer::Accept);
    let first = control(answer.subscribe()).await;
    let node = Daemon::on_server("moved-back", first.clone(), LONG).await;
    node.up(Some("tskey-auth-USER")).await;
    node.until_running(false).await;
    node.be.lock().await.record_enrolment().await.unwrap();

    let refusal = watch::Sender::new(Answer::Refusal);
    let second = control(refusal.subscribe()).await;
    let sent = reload_with(&node, &second, "tskey-auth-B").await;
    assert_eq!(sent, Some(secret_marker("tskey-auth-B")));
    node.until("refused", async |be| {
        be.engine_state().await == Some(super::State::NeedsLogin)
    })
    .await;
    assert_eq!(reload_with(&node, &first, "tskey-auth-C").await, None);
    node.end().await;
}

/// A reload that could not start the node has not used its new key, so the next one does.
#[tokio::test]
async fn a_reload_that_fails_leaves_its_key_for_the_next_one() {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login("not-used", &answer).await;
    let file = serde_json::json!({
        "version": "alpha0", "ServerURL": server, "AuthKey": "tskey-auth-B",
    });
    let key_path = {
        let mut be = node.be.lock().await;
        use_config(&mut be, &node.dir, &file.to_string());
        be.key_path.clone()
    };
    let node_key = std::fs::read(&key_path).unwrap();
    std::fs::write(&key_path, "not a key").unwrap();
    drive_reload_config(&node.be).await.unwrap_err();
    std::fs::write(&key_path, node_key).unwrap();
    let sent = reload_with(&node, &server, "tskey-auth-B").await;
    assert_eq!(sent, Some(secret_marker("tskey-auth-B")));
    node.end().await;
}

/// `up --force-reauth` ends the login. If the server refuses the new one or does not answer, the next device
/// still gets the key of the environment.
#[tokio::test]
async fn a_failed_new_login_keeps_the_key_of_the_environment() {
    let key = "tskey-auth-ENV";
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some(key.into()));
    for answers in [Answer::Down, Answer::Refusal] {
        for way in ["set", "down, up"] {
            let name = format!("{way}, {answers:?}");
            let answer = watch::Sender::new(Answer::Accept);
            let node = Daemon::on("reauth-fails", &answer, SOON).await;
            let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
            node.up(Some("tskey-auth-USER")).await;
            node.until("the login is on record", async |be| be.prefs.has_logged_in)
                .await;
            answer.send_replace(answers);
            let force = UpOptions {
                force_reauth: true,
                ..UpOptions::default()
            };
            drive_up(&node.be, None, None, force).await.unwrap();
            if answers == Answer::Refusal {
                node.until("refused", async |be| be.status().await.error.is_some())
                    .await;
            }
            let before = node.builds().await;
            if way == "set" {
                let shields = SetOptions {
                    shields_up: Some(true),
                    ..SetOptions::default()
                };
                drive_set(&node.be, shields).await.unwrap();
            } else {
                node.be.lock().await.down(Actor::Daemon).await.unwrap();
                node.up(None).await;
            }
            let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
            let builds = &builds_of(&cache)[before - 1..];
            let keys: Vec<_> = builds.iter().map(|(_, key)| *key).collect();
            assert_eq!(keys, [Some(secret_marker(key)); 2], "{name}");
            enrolment.abort();
            node.end().await;
        }
    }
}

/// `tnet status` said `Running` about a node without an engine, and a SIGHUP did nothing.
#[tokio::test]
async fn the_status_names_the_next_start_and_a_sighup_does_not_wait_for_it() {
    let answer = watch::Sender::new(Answer::Accept);
    let node = Daemon::on("status", &answer, LONG).await;
    node.up(None).await;
    node.until("running", async |be| be.status().await.self_ipv4.is_some())
        .await;
    node.end_engine().await;
    let status = node.be.lock().await.status().await;
    assert_eq!(status.state, "NeedsLogin");
    let why = status
        .health
        .iter()
        .find(|h| h.starts_with(WARN_ENGINE_ENDED));
    let why = why.unwrap_or_else(|| panic!("{:?}", status.health));
    let at = chrono::Utc::now() + LONG;
    let day = at.format("%Y-%m-%d").to_string();
    assert!(
        why.contains(&format!(". {WARN_STARTS_AGAIN} {day} ")),
        "{why}"
    );
    drive_auto_start(&node.be).await.unwrap();
    node.until("running", async |be| be.status().await.self_ipv4.is_some())
        .await;
    assert_eq!(node.be.lock().await.next_start_health(), None);
    node.end().await;
}

/// Whatever somebody decides during the wait ends it.
#[tokio::test]
async fn a_newer_decision_ends_the_wait() {
    for edge in ["down", "logout", "switch", "new profile", "up", "failed up"] {
        let wait = Duration::from_millis(600);
        let (mut be, dir, held) = backend_with_work("again-decision", |_| {}).await;
        be.restarts.first_wait = wait;
        let node = Daemon::new(be, dir);
        node.up(None).await;
        node.end_engine().await;
        let waits = |be: &Backend| be.next_start_health().is_some();
        assert!(waits(&*node.be.lock().await), "{edge}");
        match edge {
            "down" => node.be.lock().await.down(Actor::Daemon).await.unwrap(),
            "logout" => node.be.lock().await.logout(Actor::Daemon).await.unwrap(),
            "switch" => {
                node.be.lock().await.prefs.want_running = true;
                drive_switch_profile(&node.be, "work")
                    .await
                    .map(drop)
                    .unwrap();
            }
            "new profile" => {
                let mut be = node.be.lock().await;
                be.create_profile("other").await.map(drop).unwrap();
            }
            "failed up" => {
                let key = node.be.lock().await.key_path.clone();
                std::fs::write(key, "not a key").unwrap();
                let up = drive_up(&node.be, None, None, UpOptions::default()).await;
                up.unwrap_err();
            }
            _ => node.up(None).await,
        }
        assert!(!waits(&*node.be.lock().await), "{edge}");
        // The start that belongs to the decision itself, if there is one.
        if edge == "switch" {
            node.until("the target", async |be| be.device.is_some())
                .await;
        }
        assert_eq!(
            node.be.lock().await.restarts.planned,
            u32::from(matches!(edge, "down" | "logout"))
        );
        let builds = node.builds().await;
        tokio::time::sleep(wait * 2).await;
        assert_eq!(node.builds().await, builds, "{edge}");
        let up = node.be.lock().await.device.is_some();
        assert_eq!(up, matches!(edge, "switch" | "up"), "{edge}");
        drop(held);
        node.end().await;
    }
}

/// The login has gone with the key file, so the start that was planned finds nothing to do. It is over
/// then, and the status promises no other one.
#[tokio::test]
async fn a_node_without_its_key_file_is_not_started_again() {
    let answer = watch::Sender::new(Answer::Accept);
    let node = Daemon::on("key-gone", &answer, SOON).await;
    node.up(None).await;
    node.until_running(false).await;
    let builds = node.builds().await;
    std::fs::remove_file(&node.be.lock().await.key_path).unwrap();
    node.end_engine().await;
    node.until("the end of the wait", async |be| {
        be.failed_start_health().is_some() && be.next_start_health().is_none()
    })
    .await;
    tokio::time::sleep(SOON * 4).await;
    assert_eq!(node.builds().await, builds);
    assert_eq!(node.be.lock().await.restarts.planned, 1);
    node.end().await;
}

/// An end that the daemon brought about is no failure.
#[tokio::test]
async fn an_end_that_was_asked_for_starts_nothing() {
    for edge in ["down", "rebuild", "end of the daemon"] {
        let answer = watch::Sender::new(Answer::Accept);
        let node = Daemon::on("asked", &answer, SOON).await;
        node.up(None).await;
        node.until("running", async |be| be.status().await.self_ipv4.is_some())
            .await;
        match edge {
            "down" => node.be.lock().await.down(Actor::Daemon).await.unwrap(),
            "rebuild" => {
                let first = node.be.lock().await.device.clone().unwrap();
                let set = SetOptions {
                    shields_up: Some(true),
                    ..SetOptions::default()
                };
                drive_set(&node.be, set).await.map(drop).unwrap();
                let now = node.be.lock().await.device.clone().unwrap();
                assert!(!Arc::ptr_eq(&first, &now), "a rebuild");
                // The loop can hear of the end of the first engine when the new one is in place.
                let mut be = node.be.lock().await;
                be.engine_ended().await;
                let kept = be.device.as_ref().is_some_and(|dev| Arc::ptr_eq(dev, &now));
                assert!(kept, "the new engine has not ended");
            }
            _ => node.be.lock().await.shutdown().await,
        }
        let builds = node.builds().await;
        tokio::time::sleep(SOON * 6).await;
        assert_eq!(node.builds().await, builds, "{edge}");
        let be = node.be.lock().await;
        assert_eq!(be.restarts.planned, 0, "{edge}");
        assert_eq!(be.failed_start_health(), None, "{edge}");
        drop(be);
        node.end().await;
    }
}

/// A new start would send the refused auth key to control again and again.
#[tokio::test]
async fn a_refused_auth_key_starts_nothing() {
    for by_user in [true, false] {
        let answer = watch::Sender::new(Answer::Refusal);
        let name = format!("refused-by-a-user-{by_user}");
        let node = Daemon::on(&name, &answer, SOON).await;
        let key = "tskey-auth-REFUSED";
        if by_user {
            node.up(Some(key)).await;
        } else {
            let mut be = node.be.lock().await;
            be.prefs.want_running = true;
            assert!(be.auto_start(Some(key.into())).await.unwrap());
        }
        let first = node.be.lock().await.device.clone().unwrap();
        node.until("the refusal", async |be| {
            format!("{:?}", be.current_device_state()).starts_with("Some(Failed(AuthRejected")
        })
        .await;
        tokio::time::sleep(SOON * 20).await;
        assert_eq!(node.builds().await, 1, "{name}");
        let be = node.be.lock().await;
        let kept = be
            .device
            .as_ref()
            .is_some_and(|dev| Arc::ptr_eq(dev, &first));
        assert!(kept, "{name}");
        assert_eq!(be.restarts.planned, 0, "{name}");
        assert!(first.watch_state().has_changed().is_ok(), "{name}");
        drop(be);
        node.end().await;
    }
}

/// A start of the daemon's own that failed is made again only if the reason can go away.
#[tokio::test]
async fn only_a_failure_that_can_go_away_is_tried_again() {
    let answer = watch::Sender::new(Answer::Accept);
    let node = Daemon::on("failure", &answer, SOON).await;
    let (cache, key) = {
        let mut be = node.be.lock().await;
        be.prefs.want_running = true;
        std::fs::write(&be.key_path, "not a key").unwrap();
        be.auto_start(None).await.unwrap_err();
        let why = be.failed_start_health().unwrap();
        assert!(why.starts_with(WARN_NODE_NOT_STARTED), "{why}");
        assert!(!why.contains(WARN_STARTS_AGAIN), "{why}");
        assert_eq!(be.restarts.planned, 0);
        (block_builds(&mut be).await, be.key_path.clone())
    };
    tokio::time::sleep(SOON * 4).await;
    assert_eq!(node.builds().await, 0);

    std::fs::remove_file(key).unwrap();
    drive_auto_start(&node.be).await.unwrap_err();
    {
        let be = node.be.lock().await;
        let why = be.failed_start_health().unwrap();
        assert!(why.starts_with(WARN_NODE_NOT_STARTED), "{why}");
        assert!(why.contains(WARN_STARTS_AGAIN), "{why}");
    }
    node.until("a third try", async |be| be.restarts.planned >= 3)
        .await;
    assert!(node.be.lock().await.device.is_none());
    std::fs::remove_file(cache).unwrap();
    node.until("running", async |be| be.status().await.self_ipv4.is_some())
        .await;
    node.end().await;
}

#[test]
fn the_wait_grows_to_five_minutes() {
    let mut restarts = super::Restarts::default();
    let waits: Vec<u64> = (0..9)
        .map(|planned| {
            restarts.planned = planned;
            restarts.wait().as_secs()
        })
        .collect();
    assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
    restarts.planned = u32::MAX;
    assert_eq!(restarts.wait().as_secs(), 300);
}

/// An engine that ends each time soon after it is `Running` reaches the long waits. One that stays up
/// begins at the first wait again.
#[tokio::test]
async fn a_short_run_does_not_reset_the_wait() {
    let answer = watch::Sender::new(Answer::Accept);
    let node = Daemon::on("short", &answer, Duration::from_millis(20)).await;
    let longest = node.be.lock().await.restarts.longest_wait();
    node.up(None).await;
    let running = async |be: &Backend| be.status().await.self_ipv4.is_some();
    for n in 1..=4 {
        node.until("running", running).await;
        node.end_engine().await;
        assert_eq!(node.be.lock().await.restarts.planned, n);
    }
    node.until("running", running).await;
    let since = tokio::time::Instant::now();
    node.until("a long run", async |be| be.restarts.planned == 0)
        .await;
    assert!(since.elapsed() > longest / 2, "{:?}", since.elapsed());
    node.end().await;
}
