//! `up --force-reauth` on a real engine, against a control server on 127.0.0.1.

use std::{sync::Arc, time::Duration};

use tailscale::{Device, DeviceState};
use tokio::sync::{Mutex, watch};

use super::{
    Backend, State, UpOptions, drive_up,
    late_start_tests::{Answer, control, login_url},
    names_login_server, rebuild_running_device,
};
use crate::{localapi::StatusReport, prefs::Prefs};

type Shared = Arc<Mutex<Backend>>;

fn force() -> UpOptions {
    UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    }
}

/// The first status that `wanted` accepts.
async fn status(be: &Shared, what: &str, wanted: impl Fn(&StatusReport) -> bool) -> StatusReport {
    let mut last = None;
    let seen = async {
        loop {
            let status = be.lock().await.status().await;
            if wanted(&status) {
                return status;
            }
            last = Some((status.state, status.auth_url, status.error, status.login));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let seen = tokio::time::timeout(Duration::from_secs(40), seen).await;
    seen.unwrap_or_else(|_| panic!("{what}: {last:?}"))
}

/// Wait until the login with the URL number `n` waits for a person on a node that still works.
async fn asked(be: &Shared, n: u8) {
    let url = login_url(n);
    // Right after a rebuild the engine can still be taking in the first network map.
    let works = |s: &StatusReport| s.state == "Running" && s.self_ipv4.is_some();
    let asked = |s: &StatusReport| s.auth_url.as_ref() == Some(&url) && works(s);
    let status = status(be, "a login URL on a node that works", asked).await;
    let login = status.login.expect("a login");
    assert!(!login.finished && login.error.is_none(), "{login:?}");
}

async fn device(be: &Shared) -> Arc<Device> {
    be.lock().await.device.clone().unwrap()
}

async fn key(be: &Shared) -> Vec<u8> {
    std::fs::read(&be.lock().await.key_path).unwrap()
}

/// The login on record, in memory and in the file, is one on the server of the settings.
async fn login_is_on_record(be: &Shared) {
    let be = be.lock().await;
    let server = be.prefs.control_url.as_deref().unwrap().parse().unwrap();
    let saved = Prefs::load(&be.prefs_path).await.unwrap();
    for login in [&be.prefs.login_server, &saved.login_server] {
        assert!(names_login_server(login.as_deref(), &server), "{login:?}");
    }
}

/// A node that control has accepted.
async fn running(
    mut be: Backend,
    answer: &watch::Sender<Answer>,
    auth_key: Option<&str>,
) -> Shared {
    be.prefs.control_url = Some(control(answer.subscribe()).await);
    let be = Arc::new(Mutex::new(be));
    let auth_key = auth_key.map(secrecy::SecretString::from);
    drive_up(&be, auth_key, None, UpOptions::default())
        .await
        .unwrap();
    let up = status(&be, "up", |s| s.self_ipv4.is_some()).await;
    assert_eq!((up.state.as_str(), up.login), ("Running", None));
    be
}

pub(super) async fn in_place(be: Backend) {
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    be.lock().await.record_enrolment().await.unwrap();
    let (first, k1) = (device(&be).await, key(&be).await);

    // A login that nobody finishes changes nothing, and asking again gives the same URL.
    answer.send_replace(Answer::LoginUrl(1));
    for _ in 0..2 {
        drive_up(&be, None, None, force()).await.unwrap();
        asked(&be, 1).await;
    }
    assert!(Arc::ptr_eq(&first, &device(&be).await));
    assert_eq!(key(&be).await, k1);
    login_is_on_record(&be).await;
    {
        let be = be.lock().await;
        assert_eq!(be.engine_state().await, Some(State::Running));
        assert!(!be.auth_key_gate().await.needs_login);
        let other = UpOptions {
            control_url: Some("https://other.example".into()),
            ..UpOptions::default()
        };
        assert!(be.up_control_url_guard(&other).await);
    }
    // The watch feed names the URL and keeps the state.
    let mut notify = tailscale::Notify::default();
    notify.state = Some(first.device_state());
    assert!(matches!(notify.state, Some(DeviceState::NeedsLogin(_))));
    crate::server::keep_running_while_logging_in(&mut notify, &first).await;
    assert_eq!(notify.state, Some(DeviceState::Running));

    // Control refuses it.
    answer.send_replace(Answer::Refusal);
    let ended = |s: &StatusReport| s.login.as_ref().is_some_and(|login| login.finished);
    let refused = status(&be, "refused", ended).await;
    let reason = refused.login.unwrap().error.expect("a reason");
    assert!(reason.contains("no such key"), "{reason}");
    assert_eq!(
        (refused.state.as_str(), refused.auth_url),
        ("Running", None)
    );
    assert_eq!(key(&be).await, k1);
    login_is_on_record(&be).await;

    // The next one is finished: the same device has a new key, and it is saved.
    answer.send_replace(Answer::LoginUrl(2));
    drive_up(&be, None, None, force()).await.unwrap();
    asked(&be, 2).await;
    answer.send_replace(Answer::Accept);
    let done = status(&be, "logged in", ended).await;
    assert_eq!(done.login.unwrap().error, None);
    assert_ne!(key(&be).await, k1, "the new key is saved first");
    status(&be, "up again", |s| {
        s.state == "Running" && s.auth_url.is_none()
    })
    .await;
    assert!(Arc::ptr_eq(&first, &device(&be).await));
    login_is_on_record(&be).await;
    // The next login on this device waits for a key of its own: the one above does not count.
    let saved = be.lock().await.key_saved(&first).expect("a key writer");
    let next = tokio::time::timeout(Duration::from_millis(200), saved.new_key_written());
    assert!(next.await.is_err(), "no new key yet");
    drop(first);
    // The command that changes nothing still saves what an earlier one could not.
    let prefs = be.lock().await.prefs_path.clone();
    let _ = std::fs::remove_file(&prefs);
    std::fs::create_dir(&prefs).unwrap();
    be.lock().await.save_prefs().await;
    let unsaved = drive_up(&be, None, None, force()).await.unwrap_err();
    assert!(
        unsaved.to_string().contains("could not be saved"),
        "{unsaved}"
    );
    std::fs::remove_dir(&prefs).unwrap();
    drive_up(&be, None, None, force()).await.unwrap();
    assert!(be.lock().await.unsaved_prefs.is_none() && prefs.is_file());
    be.lock().await.stop_device().await;
}

pub(super) async fn after_a_rebuild(be: Backend) {
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, Some("tskey-auth-once")).await;
    let k1 = key(&be).await;
    let mut before = device(&be).await;
    answer.send_replace(Answer::LoginUrl(1));

    // The engine would use the auth key again, so the login gets a device without it.
    drive_up(&be, None, None, force()).await.unwrap();
    asked(&be, 1).await;
    let mut now = device(&be).await;
    assert!(!Arc::ptr_eq(&before, &now));
    assert!(!be.lock().await.built_with_credentials);
    before = now;

    // Another setting needs a new device too.
    let opts = UpOptions {
        hostname: Some("renamed".into()),
        ..force()
    };
    drive_up(&be, None, None, opts).await.unwrap();
    asked(&be, 1).await;
    now = device(&be).await;
    assert!(!Arc::ptr_eq(&before, &now));
    before = now;

    // A `set` that rebuilds the device goes on with the login.
    let generation = be.lock().await.generation;
    rebuild_running_device(&be, "set", generation, &mut None, None)
        .await
        .unwrap();
    asked(&be, 1).await;
    assert!(!Arc::ptr_eq(&before, &device(&be).await));
    assert_eq!(key(&be).await, k1);

    // A plain `up` does not.
    drive_up(&be, None, None, UpOptions::default())
        .await
        .unwrap();
    let up = status(&be, "up", |s| s.self_ipv4.is_some()).await;
    assert_eq!((up.login, up.auth_url), (None, None));
    drop(before);
    be.lock().await.stop_device().await;
}

fn set_environment_key() {
    super::tests::ENV_AUTH_KEY.with(|k| *k.borrow_mut() = Some("tskey-auth-from-env".into()));
}

/// A node with a login is built without the auth key of the environment. `up --force-reauth` uses that
/// key, so it needs a new registration.
pub(super) async fn with_an_environment_key(be: Backend) {
    set_environment_key();
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    let k1 = key(&be).await;
    let generation = be.lock().await.generation;
    rebuild_running_device(&be, "set", generation, &mut None, None)
        .await
        .unwrap();
    status(&be, "rebuilt", |s| s.self_ipv4.is_some()).await;
    assert!(!be.lock().await.built_with_credentials, "after a set");
    let before = device(&be).await;

    drive_up(&be, None, None, force()).await.unwrap();
    status(&be, "registered again", |s| s.self_ipv4.is_some()).await;
    assert!(!Arc::ptr_eq(&before, &device(&be).await));
    // The file gets the new key once the server has accepted it.
    let accepted = async {
        while key(&be).await == k1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let accepted = tokio::time::timeout(Duration::from_secs(20), accepted).await;
    accepted.expect("the node has a new key");
    assert!(be.lock().await.built_with_credentials, "a new login");
    drop(before);

    // The start at boot is another path.
    let mut be = be.lock().await;
    be.stop_device().await;
    let secret = "tskey-client-from-env";
    super::tests::ENV_CLIENT_SECRET.with(|s| *s.borrow_mut() = Some(secret.into()));
    assert!(be.auto_start(None).await.unwrap());
    super::tests::ENV_CLIENT_SECRET.with(|s| *s.borrow_mut() = None);
    assert!(be.built_with_credentials, "after a start at boot");
    let cache_dir = super::profile::profile_netmap_cache_dir(&be.state_dir, &be.current_profile);
    let builds = super::tests::recorded_builds(&cache_dir);
    let sent = builds.last().unwrap().client_secret;
    assert_eq!(sent, Some(super::tests::secret_marker(secret)));
    be.stop_device().await;
}

/// A node that moved to another control server runs without the key, which was not given for that
/// server. The login stays on this device: a new registration would send the key there.
pub(super) async fn with_an_environment_key_for_another_server(be: Backend) {
    set_environment_key();
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    let generation = {
        let mut be = be.lock().await;
        be.prefs.control_url = Some(control(answer.subscribe()).await);
        be.generation
    };
    rebuild_running_device(&be, "set", generation, &mut None, None)
        .await
        .unwrap();
    status(&be, "moved", |s| s.self_ipv4.is_some()).await;
    assert!(!be.lock().await.built_with_credentials);
    let (moved, k1) = (device(&be).await, key(&be).await);

    answer.send_replace(Answer::LoginUrl(1));
    drive_up(&be, None, None, force()).await.unwrap();
    assert!(Arc::ptr_eq(&moved, &device(&be).await));
    asked(&be, 1).await;
    assert_eq!(key(&be).await, k1);
    drop(moved);
    be.lock().await.stop_device().await;
}

/// The engine gives a node no new key while Tailnet Lock is on, because nobody signs that key.
pub(super) async fn with_tailnet_lock(be: Backend) {
    let answer = watch::Sender::new(Answer::AcceptLocked);
    let be = running(be, &answer, None).await;
    let (first, k1) = (device(&be).await, key(&be).await);
    let locked = async {
        while !matches!(first.tka_status().await, Ok(Some(lock)) if lock.is_enabled()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let locked = tokio::time::timeout(Duration::from_secs(20), locked).await;
    locked.expect("the node knows of the lock");
    let refused = drive_up(&be, None, None, force()).await.unwrap_err();
    assert!(refused.to_string().contains("Tailnet Lock"), "{refused:#}");
    assert!(Arc::ptr_eq(&first, &device(&be).await));

    let opts = UpOptions {
        hostname: Some("renamed".into()),
        ..force()
    };
    drive_up(&be, None, None, opts).await.unwrap();
    let ended = |s: &StatusReport| s.login.as_ref().is_some_and(|login| login.finished);
    let status = status(&be, "refused", ended).await;
    let reason = status.login.unwrap().error.expect("a reason");
    assert!(reason.contains("Tailnet Lock"), "{reason}");
    assert_eq!((status.state.as_str(), status.auth_url), ("Running", None));
    assert_eq!(key(&be).await, k1);
    drop(first);
    be.lock().await.stop_device().await;
}

/// Which `up` a running node refuses, by the server in use and the one that the `up` leaves.
pub(super) async fn control_url_guard(be: Backend) {
    const DEFAULT: Option<&str> = Some("https://controlplane.tailscale.com");
    const CUSTOM: Option<&str> = Some("https://hs.example.com");
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    let mut be = be.lock().await;
    // (saved, environment, named by `up`, `--reset`) -> refused
    for (saved, env, named, reset, refused) in [
        (None, None, DEFAULT, false, false),
        (None, None, CUSTOM, false, true),
        (CUSTOM, None, None, false, false),
        (CUSTOM, None, None, true, true),
        (CUSTOM, None, CUSTOM, true, false),
        (DEFAULT, None, None, true, false),
        (None, CUSTOM, DEFAULT, false, true),
        (None, CUSTOM, CUSTOM, false, false),
        (None, CUSTOM, None, true, false),
        (DEFAULT, CUSTOM, None, false, false),
        (DEFAULT, CUSTOM, None, true, true),
        (CUSTOM, CUSTOM, None, true, false),
    ] {
        be.prefs.control_url = saved.map(Into::into);
        let env = env.map(|url| url.parse().unwrap());
        super::tests::ENV_CONTROL_URL.with(|u| *u.borrow_mut() = env.clone());
        let mut opts = UpOptions {
            control_url: named.map(Into::into),
            reset,
            ..UpOptions::default()
        };
        let case = format!("{saved:?} {env:?} {named:?} {reset}");
        assert_eq!(be.up_control_url_guard(&opts).await, refused, "{case}");
        opts.force_reauth = true;
        assert!(!be.up_control_url_guard(&opts).await, "{case}");
    }
    be.stop_device().await;
}

/// A `reload-config` with an `AuthKey` on a node that is `Running`, with the same server or another one.
pub(super) async fn reload_while_running(be: Backend, moved: bool) {
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    let first = be.lock().await.prefs.control_url.clone().unwrap();
    let second = control(answer.subscribe()).await;
    let server = if moved { &second } else { &first };
    let cache_dir = {
        let mut be = be.lock().await;
        be.record_enrolment().await.unwrap();
        assert_eq!(be.engine_state().await, Some(State::Running));
        let file = serde_json::json!({
            "version": "alpha0", "ServerURL": server, "AuthKey": "tskey-auth-reload",
        });
        let dir = be.state_dir.clone();
        super::tests::use_config(&mut be, &dir, &file.to_string());
        super::profile::profile_netmap_cache_dir(&be.state_dir, &be.current_profile)
    };
    let before = super::tests::builds_of(&cache_dir).len();
    let old = device(&be).await;
    let action = super::drive_reload_config(&be).await.unwrap();
    let (wanted, key) = match moved {
        true => (super::ReloadAction::Start, Some("tskey-auth-reload")),
        false => (super::ReloadAction::Rebuild, None),
    };
    assert_eq!(action, Some(wanted), "moved: {moved}");
    let rebuilt = async {
        while be
            .lock()
            .await
            .device
            .as_ref()
            .is_none_or(|now| Arc::ptr_eq(now, &old))
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let rebuilt = tokio::time::timeout(Duration::from_secs(40), rebuilt);
    rebuilt.await.expect("a new device");
    status(&be, "up again", |s| s.state == "Running").await;
    let builds = super::tests::builds_of(&cache_dir);
    let key = key.map(super::tests::secret_marker);
    let server = server.trim_end_matches('/').to_string();
    assert_eq!(builds[before..], [(server, key)], "moved: {moved}");
    be.lock().await.stop_device().await;
}

/// A reload starts a node that has its login, or builds the engine again if the node is `up`, and the
/// control server refuses it. The engine is up then, but not connected. A SIGHUP tries again without a key,
/// as the reload did. Once the node runs, the choice of that reload is over.
pub(super) async fn a_sighup_after_a_refusal(be: Backend, up: bool) {
    // The key of the case before, on the same thread.
    super::tests::ENV_AUTH_KEY.with(|k| *k.borrow_mut() = None);
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    let cache_dir = {
        let mut be = be.lock().await;
        be.record_enrolment().await.unwrap();
        // As after a start at boot, for the retry.
        be.mark_boot_attempted_up();
        if !up {
            be.down(super::alwayson::Actor::Daemon).await.unwrap();
        }
        let file = serde_json::json!({ "version": "alpha0", "AuthKey": "tskey-auth-reload" });
        let dir = be.state_dir.clone();
        super::tests::use_config(&mut be, &dir, &file.to_string());
        super::profile::profile_netmap_cache_dir(&be.state_dir, &be.current_profile)
    };
    let before = super::tests::builds_of(&cache_dir).len();

    let watching = tokio::spawn(super::enrolment_loop(be.clone()));
    answer.send_replace(Answer::Refusal);
    let action = super::drive_reload_config(&be).await.unwrap();
    let wanted = match up {
        true => super::ReloadAction::Rebuild,
        false => super::ReloadAction::Start,
    };
    assert_eq!(action, Some(wanted));
    status(&be, "refused", |s| {
        s.state == "NeedsLogin" && s.error.is_some()
    })
    .await;
    assert!(be.lock().await.start_key.is_some());
    // Only now: a rebuild of a node that is up still takes it.
    set_environment_key();
    super::drive_auto_start(&be).await.unwrap();
    // Not before: the engine that is up tries again by itself.
    answer.send_replace(Answer::Accept);
    status(&be, "up", |s| s.state == "Running").await;
    let builds = super::tests::builds_of(&cache_dir);
    let keys: Vec<_> = builds[before..].iter().map(|(_, key)| *key).collect();
    assert_eq!(keys, [None, None]);

    let forgotten = async {
        while be.lock().await.start_key.is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let forgotten = tokio::time::timeout(Duration::from_secs(40), forgotten);
    forgotten.await.expect("a node that runs forgets it");
    watching.abort();
    be.lock().await.stop_device().await;
}

/// Between the decision to rebuild and the rebuild, the device of before is still `Running`. If the daemon
/// looks at it then, it does not forget the choice of the reload: a new device that the server refuses still
/// has it.
pub(super) async fn a_reload_choice_outlives_the_old_device(be: Backend) {
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    let watching = tokio::spawn(super::enrolment_loop(be.clone()));
    let (reload, generation, looks) = {
        let mut be = be.lock().await;
        be.record_enrolment().await.unwrap();
        let file = serde_json::json!({ "version": "alpha0", "AuthKey": "tskey-auth-reload" });
        let dir = be.state_dir.clone();
        super::tests::use_config(&mut be, &dir, &file.to_string());
        let reload = be.reload().await.unwrap().unwrap();
        assert_eq!(reload.action, super::ReloadAction::Rebuild);
        (
            (reload.key, reload.file),
            be.generation,
            be.lifecycle_tx.clone(),
        )
    };
    for _ in 0..3 {
        looks.send_replace(generation);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    answer.send_replace(Answer::Refusal);
    rebuild_running_device(&be, "reload-config", generation, &mut None, Some(reload))
        .await
        .unwrap();
    status(&be, "refused", |s| {
        s.state == "NeedsLogin" && s.error.is_some()
    })
    .await;
    let kept = be.lock().await.start_key;
    assert_eq!(kept, Some(super::StartKey::KeepLogin));
    watching.abort();
    be.lock().await.stop_device().await;
}

/// Two reloads with an `AuthKey` on a node that is `Running`: one that changes nothing, and one that cannot
/// start the node again and leaves it as it is. In both cases the daemon does not keep the key.
pub(super) async fn a_reload_forgets_the_auth_key(be: Backend) {
    let answer = watch::Sender::new(Answer::Accept);
    let be = running(be, &answer, None).await;
    {
        let mut be = be.lock().await;
        be.record_enrolment().await.unwrap();
        let file = serde_json::json!({ "version": "alpha0", "AuthKey": "tskey-auth-reload" });
        let dir = be.state_dir.clone();
        super::tests::use_config(&mut be, &dir, &file.to_string());
        assert!(be.start_key.is_none());
    }
    let watching = tokio::spawn(super::enrolment_loop(be.clone()));
    for rebuilds in [true, false] {
        let old = device(&be).await;
        if !rebuilds {
            // The engine has its key, but a new one could not read it.
            std::fs::write(&be.lock().await.key_path, "not a key").unwrap();
        }
        let done = super::drive_reload_config(&be).await;
        assert_eq!(done.is_ok(), rebuilds, "{done:?}");
        status(&be, "up", |s| s.state == "Running").await;
        assert_eq!(!Arc::ptr_eq(&old, &device(&be).await), rebuilds);
        let forgotten = async {
            while be.lock().await.start_key.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let forgotten = tokio::time::timeout(Duration::from_secs(20), forgotten);
        let kept = forgotten.await.is_err();
        assert!(!kept, "rebuilds: {rebuilds}");
    }
    watching.abort();
    be.lock().await.stop_device().await;
}
