//! The daemon starts a node again whose engine ended by itself, or whose own start failed. On a real
//! engine, against a control server on 127.0.0.1.

use std::{path::PathBuf, sync::Arc, time::Duration};

use tokio::sync::{Mutex, watch};

use super::{
    Backend, SetOptions, UpOptions, WARN_ENGINE_ENDED, WARN_NODE_NOT_STARTED, WARN_STARTS_AGAIN,
    alwayson::Actor,
    auto_start::{Shared, WARN_FILE_KEY_REFUSED, start_again},
    drive_auto_start, drive_reload_config, drive_set, drive_switch_profile, drive_up,
    late_start_tests::{Answer, Tailnet, control, control_for, control_with_map, login_url},
    profile, restart_loop,
    tests::{
        ENV_AUTH_KEY, ENV_CLIENT_SECRET, backend_for, backend_with_work, block_builds, builds_of,
        hold_builds, recorded_builds, secret_marker, use_config, wait_for_bring_up_in_flight,
    },
};

/// A daemon with its restart task.
pub(super) struct Daemon {
    pub(super) be: Shared,
    pub(super) dir: PathBuf,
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

    pub(super) async fn on_server(name: &str, server: String, first_wait: Duration) -> Self {
        let dir =
            std::env::temp_dir().join(format!("tailnetd-again-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = backend_for(&dir);
        be.prefs.control_url = Some(server);
        be.restarts.first_wait = first_wait;
        Self::new(be, dir)
    }

    pub(super) async fn up(&self, key: Option<&str>) {
        let key = key.map(secrecy::SecretString::from);
        drive_up(&self.be, key, None, UpOptions::default())
            .await
            .unwrap();
    }

    pub(super) async fn until(&self, what: &str, is: impl AsyncFn(&Backend) -> bool) {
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
    pub(super) async fn end_engine(&self) {
        let dev = self.be.lock().await.device.clone().unwrap();
        dev.stop();
        self.until("the daemon takes the ended engine down", async |be| {
            be.device.as_ref().is_none_or(|now| !Arc::ptr_eq(now, &dev))
        })
        .await;
    }

    pub(super) async fn builds(&self) -> usize {
        let be = self.be.lock().await;
        builds_of(&profile::profile_netmap_cache_dir(
            &self.dir,
            &be.current_profile,
        ))
        .len()
    }

    pub(super) async fn end(self) {
        self.task.abort();
        self.be.lock().await.stop_device().await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(super) const SOON: Duration = Duration::from_millis(50);
/// Long enough that it does not end during a test.
pub(super) const LONG: Duration = Duration::from_secs(3600);

/// The new start uses the login of a node that has one. A node that had not logged in yet goes on with the
/// key of its open login, also if a user gave it and the environment has another one.
#[tokio::test]
async fn a_node_starts_again_when_its_engine_ends() {
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some("tskey-auth-ENV".into()));
    let (file, user) = ("tskey-auth-FILE", "tskey-auth-USER");
    // Without the loop that records a login, the daemon still has the auth key of a node that is up.
    for (by_user, accepted, recorded, again) in [
        (true, true, true, None),
        (false, true, true, None),
        (false, true, false, None),
        (true, false, true, Some(user)),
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
            node.up(Some(user)).await;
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
/// first login, each start needs the key that the user gave, and neither the environment nor a key that the
/// file had before takes its place. A new key of the config file does, also after the end of a login.
#[tokio::test]
async fn only_a_node_without_a_login_uses_the_key_of_the_environment() {
    let (key, secret) = ("tskey-auth-ENV", "tskey-client-ENV");
    let (of_the_file, user) = ("tskey-auth-FILE", "tskey-auth-USER");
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
                ("reload", false, _) | ("reload", _, true) => Some(of_the_file),
                (_, false, _) => Some(user),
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
pub(super) async fn reload_with(node: &Daemon, server: &str, key: &str) -> Option<u64> {
    // Not locked: the user can still use `set`, `down` and `up`.
    let file = serde_json::json!({
        "version": "alpha0", "ServerURL": server, "AuthKey": key, "Locked": false,
    });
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
pub(super) async fn node_with_an_expired_login(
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
        assert!(be.has_open_key(), "{key}");
        let kept = be
            .open_login
            .as_ref()
            .is_some_and(|login| login.has(&key.into()));
        assert!(kept, "{key}");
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

/// Which key the next build after `change` got.
pub(super) async fn next_build(node: &Daemon, change: impl AsyncFnOnce()) -> Option<u64> {
    let before = node.builds().await;
    change().await;
    let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
    node.until("one more device", async |be| {
        builds_of(&cache).len() > before && be.device.is_some()
    })
    .await;
    builds_of(&cache).last().unwrap().1
}

/// A `set` that builds the engine again.
pub(super) async fn set_shields(node: &Daemon, shields_up: bool) -> Option<u64> {
    let opts = SetOptions {
        shields_up: Some(shields_up),
        ..Default::default()
    };
    next_build(node, async || drive_set(&node.be, opts).await.unwrap()).await
}

pub(super) async fn down(node: &Daemon) {
    let be = &node.be;
    be.lock().await.down(Actor::Daemon).await.unwrap();
}

/// While the server has not answered the login with the key of the file, no other command loses that key.
/// Go's control client keeps its key for as long as it lives, and each start reads the file again.
#[tokio::test]
async fn a_login_that_is_not_done_keeps_the_key_of_the_file() {
    let key = "tskey-auth-B";
    let sent = Some(secret_marker(key));
    for way in [
        "set",
        "down and up",
        "down and reload",
        "restart and reload",
    ] {
        let answer = watch::Sender::new(Answer::Accept);
        let (mut node, server) = node_with_an_expired_login("open", &answer).await;
        answer.send_replace(Answer::Down);
        assert_eq!(reload_with(&node, &server, key).await, sent, "{way}");
        // Twice: the first time must not use it up.
        for turn in [true, false] {
            let got = match way {
                "set" => set_shields(&node, turn).await,
                "down and up" => {
                    down(&node).await;
                    next_build(&node, async || node.up(None).await).await
                }
                "down and reload" => {
                    down(&node).await;
                    reload_with(&node, &server, key).await
                }
                _ => {
                    let dir = node.dir.clone();
                    node.task.abort();
                    node.be.lock().await.stop_device().await;
                    let mut be = backend_for(&dir);
                    be.prefs = crate::prefs::Prefs::load(&be.prefs_path).await.unwrap();
                    // As the daemon does at boot.
                    let source = crate::conffile::ConfigSource::File(dir.join("config.json"));
                    be.set_config_source(source.clone());
                    let config = crate::conffile::load(&source).unwrap();
                    let of_the_file = be.apply_config(&config).await.unwrap();
                    assert!(be.auto_start(of_the_file).await.unwrap());
                    node = Daemon::new(be, dir);
                    reload_with(&node, &server, key).await
                }
            };
            assert_eq!(got, sent, "{way}, first: {turn}");
        }
        node.end().await;
    }
}

/// After a clear no of the server, the key is not sent again until the file has another one.
#[tokio::test]
async fn a_key_of_the_file_that_was_refused_is_not_used_again() {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login("refused", &answer).await;
    answer.send_replace(Answer::Refusal);
    let sent = reload_with(&node, &server, "tskey-auth-B").await;
    assert_eq!(sent, Some(secret_marker("tskey-auth-B")));
    node.until("refused", async |be| {
        be.engine_state().await == Some(super::State::NeedsLogin)
    })
    .await;
    assert_eq!(set_shields(&node, true).await, None);
    answer.send_replace(Answer::Down);
    assert_eq!(set_shields(&node, false).await, None);
    down(&node).await;
    let sent = next_build(&node, async || node.up(None).await).await;
    assert_eq!(sent, None);
    assert_eq!(reload_with(&node, &server, "tskey-auth-B").await, None);
    let another = reload_with(&node, &server, "tskey-auth-C").await;
    assert_eq!(another, Some(secret_marker("tskey-auth-C")));
    node.end().await;
}

/// The server took the key and ended the login at once. A key can be good for one login only, so it is
/// not sent again.
#[tokio::test]
async fn a_key_of_the_file_that_was_accepted_is_not_used_again() {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login("accepted", &answer).await;
    let sent = reload_with(&node, &server, "tskey-auth-B").await;
    assert_eq!(sent, Some(secret_marker("tskey-auth-B")));
    node.until("the new login has ended too", async |be| {
        be.current_device_state() == Some(tailscale::DeviceState::Expired)
    })
    .await;
    answer.send_replace(Answer::Down);
    for shields_up in [true, false] {
        assert_eq!(set_shields(&node, shields_up).await, None);
    }
    node.end().await;
}

/// The key of the file goes only to the server that the file names.
#[tokio::test]
async fn another_server_does_not_get_the_key_of_the_file() {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login("elsewhere", &answer).await;
    let other = control(answer.subscribe()).await;
    answer.send_replace(Answer::Down);
    let key = "tskey-auth-B";
    let sent = reload_with(&node, &server, key).await;
    assert_eq!(sent, Some(secret_marker(key)));
    for server in [other, server] {
        let opts = UpOptions {
            control_url: Some(server),
            ..Default::default()
        };
        let up = async || drive_up(&node.be, None, None, opts).await.unwrap();
        assert_eq!(next_build(&node, up).await, None);
    }
    node.end().await;
}

/// The engine tries a refused key again by itself, so its state can change after the answer. The daemon
/// keeps the answer, and `tnet status` shows it without the key.
#[tokio::test]
async fn the_status_says_that_the_key_of_the_file_was_refused() {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login("says", &answer).await;
    let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
    answer.send_replace(Answer::Refusal);
    let key = "tskey-auth-B";
    reload_with(&node, &server, key).await;
    let says = async |be: &Backend| {
        let health = be.status().await.health;
        assert!(!health.iter().any(|text| text.contains(key)));
        health.iter().any(|text| text == WARN_FILE_KEY_REFUSED)
    };
    node.until("the status says it", says).await;
    answer.send_replace(Answer::Down);
    assert_eq!(set_shields(&node, true).await, None);
    assert!(says(&*node.be.lock().await).await, "after a rebuild");
    let sent = reload_with(&node, &server, "tskey-auth-C").await;
    assert_eq!(sent, Some(secret_marker("tskey-auth-C")));
    assert!(!says(&*node.be.lock().await).await, "with another key");
    enrolment.abort();
    node.end().await;
}

/// A key that the user gives wins, and the one of the file does not come back after it.
#[tokio::test]
async fn a_key_of_the_user_ends_the_login_with_the_key_of_the_file() {
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = node_with_an_expired_login("by-hand", &answer).await;
    answer.send_replace(Answer::Down);
    reload_with(&node, &server, "tskey-auth-B").await;
    let user = "tskey-auth-USER";
    let sent = next_build(&node, async || node.up(Some(user)).await).await;
    assert_eq!(sent, Some(secret_marker(user)));
    assert_ne!(
        set_shields(&node, true).await,
        Some(secret_marker("tskey-auth-B"))
    );
    node.end().await;
}

/// A refusal of another server says nothing about the login on the server of before, and a login that is
/// still open there does not either.
#[tokio::test]
async fn a_refusal_of_another_server_does_not_end_the_login() {
    for second in [Answer::Refusal, Answer::Down] {
        back_from_another_server(second).await;
    }
}

async fn back_from_another_server(second: Answer) {
    let refused = matches!(second, Answer::Refusal);
    let answer = watch::Sender::new(Answer::Accept);
    let first = control(answer.subscribe()).await;
    let node = Daemon::on_server("moved-back", first.clone(), LONG).await;
    node.up(Some("tskey-auth-USER")).await;
    node.until_running(false).await;
    node.be.lock().await.record_enrolment().await.unwrap();

    let second = watch::Sender::new(second);
    let second = control(second.subscribe()).await;
    let sent = reload_with(&node, &second, "tskey-auth-B").await;
    assert_eq!(sent, Some(secret_marker("tskey-auth-B")));
    let state = match refused {
        true => super::State::NeedsLogin,
        false => super::State::Starting,
    };
    node.until("the answer", async |be| {
        be.engine_state().await == Some(state)
    })
    .await;
    // With another key after the refusal, and with the same key while the login is open.
    let key = if refused {
        "tskey-auth-C"
    } else {
        "tskey-auth-B"
    };
    assert_eq!(reload_with(&node, &first, key).await, None);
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

/// A reload that cannot know if the login has ended does not use a new key, and the next one still does:
/// after a `down`, and while the server does not answer. The reload that switches the node off does know it.
#[tokio::test]
async fn a_new_key_stays_new_until_the_state_of_the_login_is_known() {
    for way in ["down", "switched off", "no answer"] {
        let answer = watch::Sender::new(Answer::Accept);
        let (node, server) = node_with_an_expired_login("not-known", &answer).await;
        if way == "switched off" {
            let file = serde_json::json!({
                "version": "alpha0", "ServerURL": server, "AuthKey": "tskey-auth-B", "Enabled": false,
            });
            use_config(&mut *node.be.lock().await, &node.dir, &file.to_string());
            drive_reload_config(&node.be).await.unwrap();
        } else {
            node.be.lock().await.down(Actor::Daemon).await.unwrap();
        }
        assert!(node.be.lock().await.device.is_none(), "{way}");
        if way == "no answer" {
            answer.send_replace(Answer::Down);
            node.up(None).await;
            let state = node.be.lock().await.engine_state().await;
            assert_eq!(state, Some(super::State::Starting));
        }
        let sent = reload_with(&node, &server, "tskey-auth-B").await;
        if way == "switched off" {
            assert_eq!(sent, Some(secret_marker("tskey-auth-B")));
            node.end().await;
            continue;
        }
        assert_eq!(sent, None, "{way}");

        answer.send_replace(Answer::Accept);
        node.until("the login has ended", async |be| {
            be.current_device_state() == Some(tailscale::DeviceState::Expired)
        })
        .await;
        let sent = reload_with(&node, &server, "tskey-auth-B").await;
        let key = Some(secret_marker("tskey-auth-B"));
        assert_eq!(sent, key, "{way}");
        node.end().await;
    }
}

/// A key that the file got while the login was good is no new one after the login has ended: an admin who
/// ends it wants a new login.
#[tokio::test]
async fn a_key_from_before_the_end_of_the_login_is_not_used() {
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::new(Tailnet::default());
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("not-new", server.clone(), LONG).await;
    let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
    node.up(Some("tskey-auth-USER")).await;
    node.until_running(true).await;
    assert_eq!(reload_with(&node, &server, "tskey-auth-B").await, None);
    node.until_running(true).await;

    tailnet.send_modify(Tailnet::expire);
    node.until("the login has ended", async |be| {
        be.current_device_state() == Some(tailscale::DeviceState::Expired)
    })
    .await;
    assert_eq!(reload_with(&node, &server, "tskey-auth-B").await, None);
    enrolment.abort();
    node.end().await;
}

/// A node that got key B in its config file, and a reload, while it waited for the approval of an admin.
/// It still waits.
async fn node_with_a_key_from_the_wait_for_approval(
    name: &str,
    answer: &watch::Sender<Answer>,
    tailnet: &watch::Sender<Tailnet>,
) -> (Daemon, String) {
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server(name, server.clone(), LONG).await;
    let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
    let waits = async |be: &Backend| {
        be.prefs.has_logged_in
            && be.current_device_state() == Some(tailscale::DeviceState::NeedsMachineAuth)
    };
    node.up(Some("tskey-auth-USER")).await;
    node.until("the node waits for the approval", waits).await;
    assert_eq!(reload_with(&node, &server, "tskey-auth-B").await, None);
    node.until("the node waits again", waits).await;
    enrolment.abort();
    (node, server)
}

/// The same for a key that the file got while the node waited for the approval of an admin.
#[tokio::test]
async fn a_key_from_the_wait_for_approval_is_not_used_after_the_end_of_the_login() {
    let answer = watch::Sender::new(Answer::Approval);
    let tailnet = watch::Sender::new(Tailnet::default());
    let (node, server) =
        node_with_a_key_from_the_wait_for_approval("approved", &answer, &tailnet).await;
    answer.send_replace(Answer::Accept);
    node.until_running(true).await;

    tailnet.send_modify(Tailnet::expire);
    node.until("the login has ended", async |be| {
        be.current_device_state() == Some(tailscale::DeviceState::Expired)
    })
    .await;
    assert_eq!(reload_with(&node, &server, "tskey-auth-B").await, None);
    node.end().await;
}

/// The same if the login ends before an admin has approved the node. The reload says what to do.
#[tokio::test]
async fn a_key_from_the_wait_for_approval_is_not_used_if_the_login_ends_during_the_wait() {
    let answer = watch::Sender::new(Answer::Approval);
    let tailnet = watch::Sender::new(Tailnet::default());
    let (node, _) =
        node_with_a_key_from_the_wait_for_approval("not-approved", &answer, &tailnet).await;
    answer.send_replace(Answer::LoginUrl(1));
    node.until("the server asks for a login", async |be| {
        be.engine_state().await == Some(super::State::NeedsLogin)
    })
    .await;
    let super::Reload { key, note, .. } = node.be.lock().await.reload().await.unwrap().unwrap();
    assert_eq!(key, super::StartKey::KeepLogin);
    let note = note.unwrap();
    assert!(
        note.contains("put a new AuthKey in the file and run \"tnet reload-config\""),
        "{note}"
    );
    node.end().await;
}

/// The login of a node ended on the server. A plain `up` asks for a login with a link, also if the
/// environment has an auth key, and the node keeps its address.
#[tokio::test]
async fn an_expired_node_gets_a_link_and_not_the_key_of_the_environment() {
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some("tskey-auth-ENV".into()));
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::new(Tailnet::default());
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("link", server, SOON).await;
    let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
    node.up(Some("tskey-auth-USER")).await;
    node.until_running(true).await;
    let address = node.be.lock().await.status().await.self_ipv4;
    tailnet.send_modify(Tailnet::expire);
    answer.send_replace(Answer::LoginUrl(1));
    node.until("the login has expired", async |be| {
        be.current_device_state() == Some(tailscale::DeviceState::Expired)
    })
    .await;

    node.up(None).await;
    let url = login_url(1);
    node.until("a login link", async |be| {
        be.status().await.auth_url.as_ref() == Some(&url)
    })
    .await;
    let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
    assert_eq!(builds_of(&cache).last().unwrap().1, None);
    answer.send_replace(Answer::Accept);
    node.until("running", async |be| {
        let status = be.status().await;
        status.state == "Running" && status.self_ipv4 == address
    })
    .await;
    enrolment.abort();
    node.end().await;
}

/// `up --force-reauth` with an auth key gives the node a new key and keeps the node. If the server refuses
/// the auth key or does not answer, the node still has its old login. Each later start is a normal one: it
/// makes no other key and sends no auth key.
#[tokio::test]
async fn a_forced_login_with_an_auth_key_is_for_one_start() {
    let env = "tskey-auth-ENV";
    let force = || UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    for answers in [Answer::Accept, Answer::Down, Answer::Refusal] {
        for (way, key) in [
            ("set", None),
            ("down, up", Some("K")),
            ("engine ends", None),
        ] {
            let name = format!("{way}, {answers:?}");
            ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some(env.into()));
            let answer = watch::Sender::new(Answer::Accept);
            let node = Daemon::on("reauth", &answer, SOON).await;
            let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
            node.up(Some("tskey-auth-USER")).await;
            node.until("the login is on record", async |be| be.prefs.has_logged_in)
                .await;
            node.until_running(true).await;
            let address = node.be.lock().await.status().await.self_ipv4;
            let key_file = node.be.lock().await.key_path.clone();
            let old = std::fs::read(&key_file).unwrap();
            let before = node.builds().await;

            answer.send_replace(answers);
            let secret = key.map(secrecy::SecretString::from);
            drive_up(&node.be, secret, None, force()).await.unwrap();
            let runs = async |be: &Backend| {
                let status = be.status().await;
                status.state == "Running" && status.self_ipv4 == address
            };
            match answers {
                Answer::Accept => {
                    node.until("logged in", runs).await;
                    let saved = async |_: &Backend| std::fs::read(&key_file).unwrap() != old;
                    node.until("the new key is on disk", saved).await;
                }
                Answer::Refusal => {
                    node.until("refused", async |be| be.status().await.error.is_some())
                        .await;
                }
                _ => {}
            }
            let login = std::fs::read(&key_file).unwrap();
            assert_eq!(login != old, answers == Answer::Accept, "{name}");

            match way {
                "set" => {
                    let shields = SetOptions {
                        shields_up: Some(true),
                        ..SetOptions::default()
                    };
                    drive_set(&node.be, shields).await.unwrap();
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
            answer.send_replace(Answer::Accept);
            node.until("running again", runs).await;
            assert_eq!(std::fs::read(&key_file).unwrap(), login, "{name}");
            let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
            let builds = recorded_builds(&cache);
            let builds: Vec<_> = builds[before..]
                .iter()
                .map(|build| (build.new_node_key, build.authkey))
                .collect();
            let sent = secret_marker(key.unwrap_or(env));
            assert_eq!(builds, [(true, Some(sent)), (false, None)], "{name}");
            enrolment.abort();
            node.end().await;
        }
    }
}

/// A change during the start of a forced login builds the device again. The new one logs in with the same
/// auth key, which the first one has not used. At another server it gets no key, so it does not ask for a
/// new login there either.
#[tokio::test]
async fn a_change_during_a_forced_login_keeps_its_auth_key() {
    let env = "tskey-auth-ENV";
    for (moves, key) in [
        (false, Some("K")),
        (false, None),
        (true, Some("K")),
        (true, None),
    ] {
        let name = format!("another server: {moves}, key: {key:?}");
        ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some(env.into()));
        let answer = watch::Sender::new(Answer::Accept);
        let node = Daemon::on("reauth-change", &answer, LONG).await;
        let enrolment = tokio::spawn(super::enrolment_loop(node.be.clone()));
        node.up(Some("tskey-auth-USER")).await;
        node.until("the login is on record", async |be| be.prefs.has_logged_in)
            .await;
        node.until_running(true).await;
        let address = node.be.lock().await.status().await.self_ipv4;
        let key_file = node.be.lock().await.key_path.clone();
        let old = std::fs::read(&key_file).unwrap();
        let before = node.builds().await;

        let hold = hold_builds(&mut *node.be.lock().await).await;
        let force = UpOptions {
            force_reauth: true,
            ..UpOptions::default()
        };
        let secret = key.map(secrecy::SecretString::from);
        let change = async {
            wait_for_bring_up_in_flight(&node.be).await;
            if moves {
                let other = control(answer.subscribe()).await;
                let file = serde_json::json!({ "version": "alpha0", "ServerURL": other });
                use_config(&mut *node.be.lock().await, &node.dir, &file.to_string());
                drive_reload_config(&node.be).await.unwrap();
            } else {
                let shields = SetOptions {
                    shields_up: Some(true),
                    ..SetOptions::default()
                };
                drive_set(&node.be, shields).await.unwrap();
            }
            drop(hold);
        };
        let (up, ()) = tokio::join!(drive_up(&node.be, secret, None, force), change);
        up.unwrap();

        let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
        let builds: Vec<_> = recorded_builds(&cache)[before..]
            .iter()
            .map(|build| (build.new_node_key, build.authkey))
            .collect();
        let forced = (true, Some(secret_marker(key.unwrap_or(env))));
        let sent = if moves { (false, None) } else { forced };
        assert_eq!(builds, [sent], "{name}");
        node.until("running", async |be| be.status().await.state == "Running")
            .await;
        if !moves {
            assert_eq!(node.be.lock().await.status().await.self_ipv4, address);
            let saved = async |_: &Backend| std::fs::read(&key_file).unwrap() != old;
            node.until("the new key is on disk", saved).await;
        }
        enrolment.abort();
        node.end().await;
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

/// A planned start that gets the lock only after a newer `up` leaves the login link of that one alone.
#[tokio::test]
async fn a_planned_start_does_not_replace_a_newer_up() {
    let answer = watch::Sender::new(Answer::LoginUrl(1));
    let node = Daemon::on("planned-late", &answer, LONG).await;
    node.up(None).await;
    let has_link = async |be: &Backend| be.status().await.auth_url == Some(login_url(1));
    node.until("a login link", has_link).await;
    node.end_engine().await;
    let planned = node.be.lock().await.generation;
    node.up(None).await;
    node.until("the link of the newer up", has_link).await;
    let builds = node.builds().await;
    start_again(&node.be, Some(planned)).await.unwrap();
    assert_eq!(node.builds().await, builds);
    assert!(has_link(&*node.be.lock().await).await);
    node.end().await;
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
