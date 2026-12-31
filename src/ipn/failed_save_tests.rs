//! A switch, a login or a removal that cannot be saved leaves the profiles as they were, and the node
//! connected. On a real engine, against a control server on 127.0.0.1.

use std::{
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use tokio::sync::{Mutex, watch};

use super::{
    Backend, DeleteOutcome, SwitchOutcome, UpOptions,
    auto_start::Shared,
    drive_switch_profile, drive_up,
    late_start_tests::{Answer, control},
    profile,
    tests::{Files, LOAD_POLICY, backend_for, files_in, hold_builds, wait_for_bring_up_in_flight},
};

/// A way to make saves fail.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Broken {
    /// No file can be made in the state directory. A full disk fails at the same step.
    ReadOnly,
    /// Only this file cannot be replaced: a directory has its name.
    File(&'static str),
}

impl Broken {
    fn set(self, dir: &Path) -> Repair {
        match self {
            Broken::ReadOnly => mode(dir, 0o500),
            Broken::File(name) => {
                let path = dir.join(name);
                std::fs::rename(&path, dir.join("aside")).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
        }
        Repair(self, dir.to_path_buf())
    }
}

struct Repair(Broken, PathBuf);

impl Repair {
    fn done(self) {
        let Repair(how, dir) = self;
        match how {
            Broken::ReadOnly => mode(&dir, 0o700),
            Broken::File(name) => {
                std::fs::remove_dir(dir.join(name)).unwrap();
                std::fs::rename(dir.join("aside"), dir.join(name)).unwrap();
            }
        }
    }
}

/// Root can write to a read-only directory.
fn is_root() -> bool {
    crate::auth::current_euid() == 0
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// What a command must not change: every file but the netmap cache.
fn saved(dir: &Path) -> Files {
    let mut files = files_in(dir);
    files.retain(|name, _| !name.iter().any(|part| part == "netmap-cache"));
    files
}

struct Node {
    be: Shared,
    dir: PathBuf,
    answer: watch::Sender<Answer>,
}

impl Node {
    /// A node that is up on the default profile, with a second profile `work` that has a key.
    async fn start(name: &str) -> Self {
        Self::start_on(name, "default").await
    }

    /// The same on the profile `on`.
    async fn start_on(name: &str, on: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("tailnetd-unsaved-{name}-{}", std::process::id()));
        if dir.exists() {
            mode(&dir, 0o700);
            std::fs::remove_dir_all(&dir).unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();
        let answer = watch::Sender::new(Answer::Accept);
        let server = control(answer.subscribe()).await;
        let mut be = backend_for(&dir);
        be.create_profile("work").await.unwrap();
        std::fs::write(&be.key_path, "a key").unwrap();
        match on {
            "default" => be.switch_profile(on).await.unwrap(),
            _ => be.create_profile(on).await.unwrap(),
        };
        be.prefs.control_url = Some(server);
        let be = Arc::new(Mutex::new(be));
        let key = Some("tskey-auth-USER".into());
        drive_up(&be, key, None, UpOptions::default())
            .await
            .unwrap();
        let node = Self { be, dir, answer };
        let running = async {
            while node.be.lock().await.status().await.self_ipv4.is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        let limit = std::time::Duration::from_secs(40);
        tokio::time::timeout(limit, running).await.expect("running");
        node.be.lock().await.record_enrolment().await.unwrap();
        node
    }

    async fn run(&self, command: &str) -> anyhow::Result<SwitchOutcome> {
        match command {
            "switch" => drive_switch_profile(&self.be, "work").await,
            "switch --new" => self.be.lock().await.create_profile("fresh").await,
            "login" => self.be.lock().await.switch_to_empty_profile().await,
            _ => unreachable!(),
        }
    }

    async fn end(self) {
        self.be.lock().await.stop_device().await;
        drop(self.answer);
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

/// The node stays connected, with the same engine and address, on its old profile.
#[tokio::test]
async fn a_switch_that_cannot_be_saved_leaves_the_node_connected() {
    failed_switches_from("default").await;
}

/// A switch from `default` writes the pointer once more at its start, and fails there. From another
/// profile, the first save that fails is one of the new profile.
#[tokio::test]
async fn a_switch_from_a_named_profile_that_cannot_be_saved_leaves_the_node_connected() {
    failed_switches_from("home").await;
}

async fn failed_switches_from(from: &str) {
    for broken in [
        Broken::ReadOnly,
        Broken::File("current-profile"),
        Broken::File("profiles.json"),
    ] {
        if broken == Broken::ReadOnly && is_root() {
            continue;
        }
        for command in ["switch", "switch --new", "login"] {
            let what = format!("{command}, {broken:?}");
            let node = Node::start_on(&format!("switch-{from}"), from).await;
            let (device, address) = {
                let be = node.be.lock().await;
                (be.device.clone().unwrap(), be.status().await.self_ipv4)
            };
            let before = saved(&node.dir);
            let repair = broken.set(&node.dir);
            let result = node.run(command).await;
            let error = format!("{:#}", result.expect_err(&what));
            repair.done();
            assert_eq!(saved(&node.dir), before, "{what}: {error}");
            let be = node.be.lock().await;
            let now = be.device.as_ref().expect(&what);
            assert!(Arc::ptr_eq(now, &device), "{what}");
            assert_eq!(be.status().await.self_ipv4, address, "{what}");
            assert_eq!(be.current_profile, from, "{what}");
            assert!(
                error.ends_with(&format!("The node stays on profile {from:?}"))
                    || broken == Broken::File("profiles.json"),
                "{what}: {error}"
            );
            drop(be);
            // Nothing is in the way of the next try.
            node.run(command).await.expect(&what);
            assert_ne!(node.be.lock().await.current_profile, from, "{what}");
            node.end().await;
        }
    }
}

/// The pointer goes last. If it cannot be replaced, the new profile and its place in the list are gone
/// again.
#[tokio::test]
async fn a_new_profile_goes_again_if_the_pointer_cannot_be_saved() {
    let dir = std::env::temp_dir().join(format!("tailnetd-unsaved-new-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut be = backend_for(&dir);
    // Not from `default`: that switch writes the pointer once more at its start.
    be.create_profile("work").await.unwrap();
    be.prefs.has_logged_in = true;
    be.persist_prefs().await.unwrap();
    let before = saved(&dir);
    for login in [false, true] {
        let repair = Broken::File("current-profile").set(&dir);
        let failed = match login {
            false => be.create_profile("fresh").await,
            true => be.switch_to_empty_profile().await,
        };
        failed.unwrap_err();
        repair.done();
        assert_eq!(saved(&dir), before, "login: {login}");
        let profiles = std::fs::read_dir(dir.join("profiles")).unwrap();
        assert_eq!(profiles.count(), 1, "login: {login}");
        assert_eq!(be.current_profile, "work");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// The control server can confirm a login while the switch stops the engine. The login is saved with the
/// old profile, and the pointer stays on the new one.
#[tokio::test]
async fn a_login_that_is_confirmed_during_a_switch_stays_with_its_profile() {
    use tailscale::DeviceState;
    let dir = std::env::temp_dir().join(format!("tailnetd-left-login-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut be = Backend::load(&dir).await.unwrap();
    be.prefs.has_logged_in = true;
    be.persist_prefs().await.unwrap();
    be.switch_to_empty_profile().await.unwrap();
    let old = be.current_profile.clone();
    be.prefs.hostname = Some("old-host".into());
    be.persist_prefs().await.unwrap();
    let default_prefs = std::fs::read(dir.join("prefs.json")).unwrap();
    *be.test_device_states.lock().unwrap() = [DeviceState::Connecting, DeviceState::Running].into();
    be.switch_profile("default").await.unwrap();
    be.test_device_states.lock().unwrap().clear();

    assert_eq!(
        std::fs::read(dir.join("prefs.json")).unwrap(),
        default_prefs
    );
    assert!(!be.login_unsaved);
    let be = Backend::load(&dir).await.unwrap();
    assert_eq!(be.current_profile, "default");
    let list = profile::load_profiles_file(&dir).await.unwrap();
    assert!(
        list.profiles.contains_key(&old),
        "a finished login is listed"
    );
    let (prefs, _) = profile::profile_paths(&dir, &old);
    let prefs: serde_json::Value = serde_json::from_slice(&std::fs::read(prefs).unwrap()).unwrap();
    assert_eq!(prefs["has_logged_in"], true);
    assert_eq!(prefs["hostname"], "old-host");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Settings that are only in memory are saved before the node leaves their profile, or it does not leave.
#[tokio::test]
async fn a_switch_does_not_lose_settings_that_are_not_saved() {
    for command in ["switch", "switch --new", "login"] {
        let node = Node::start("settings").await;
        let repair = Broken::File("prefs.json").set(&node.dir);
        let device = {
            let mut be = node.be.lock().await;
            be.prefs.hostname = Some("new-host".into());
            be.save_prefs().await;
            be.device.clone().unwrap()
        };
        let error = format!("{:#}", node.run(command).await.expect_err(command));
        for part in [
            "prefs.json",
            "\"default\"",
            "would be lost",
            "restart tailnetd",
        ] {
            assert!(error.contains(part), "{command}, {part}: {error}");
        }
        {
            let be = node.be.lock().await;
            assert!(
                Arc::ptr_eq(be.device.as_ref().unwrap(), &device),
                "{command}"
            );
            assert_eq!(be.prefs.hostname.as_deref(), Some("new-host"));
        }
        repair.done();
        node.run(command).await.unwrap();
        let mut be = node.be.lock().await;
        assert_ne!(be.current_profile, "default");
        be.switch_profile("default").await.unwrap();
        assert_eq!(be.prefs.hostname.as_deref(), Some("new-host"), "{command}");
        drop(be);
        node.end().await;
    }
}

/// `login` on a profile that never logged in empties it. Without the space for the new files nothing
/// happens. If they cannot replace the old ones at the end, only the key of the unfinished login is gone.
#[tokio::test]
async fn a_reset_that_cannot_be_saved_keeps_the_settings_and_the_name() {
    for (broken, key) in [
        (Broken::ReadOnly, true),
        (Broken::File("prefs.json"), true),
        (Broken::File("prefs.json"), false),
    ] {
        if broken == Broken::ReadOnly && is_root() {
            continue;
        }
        let dir =
            std::env::temp_dir().join(format!("tailnetd-unsaved-reset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = backend_for(&dir);
        be.prefs.hostname = Some("un-host".into());
        be.persist_prefs().await.unwrap();
        be.rename_current_profile("un").await.unwrap();
        if key {
            std::fs::write(&be.key_path, "a key").unwrap();
        }
        let before = saved(&dir);
        let generation = be.generation;
        let repair = broken.set(&dir);
        let error = be.switch_to_empty_profile().await.unwrap_err();
        let error = format!("{error:#}");
        repair.done();
        let mut left = before.clone();
        if broken == Broken::ReadOnly {
            assert!(error.ends_with("The profile was not changed"), "{error}");
            assert_eq!(be.generation, generation, "the node was not stopped");
        } else {
            assert_eq!(left.remove(Path::new("node.key.json")).is_some(), key);
            let deleted = error.contains("the key of its unfinished login is deleted");
            assert_eq!(deleted, key, "{error}");
            assert!(error.contains("Its settings were not changed"), "{error}");
        }
        assert_eq!(saved(&dir), left, "{broken:?}: {error}");
        assert_eq!(be.prefs.hostname.as_deref(), Some("un-host"));
        be.switch_to_empty_profile().await.unwrap();
        assert_eq!(be.prefs.hostname, None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// The control server can confirm the login while the reset writes its new files. The reset then leaves
/// the node alone, and the next command makes a new profile.
#[tokio::test]
async fn a_reset_does_not_delete_a_login_that_was_just_confirmed() {
    use tailscale::DeviceState;
    let dir = std::env::temp_dir().join(format!(
        "tailnetd-login-before-reset-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut be = backend_for(&dir);
    be.prefs.hostname = Some("un-host".into());
    be.persist_prefs().await.unwrap();
    be.rename_current_profile("un").await.unwrap();
    std::fs::write(&be.key_path, "a key").unwrap();
    let before = files_in(&dir);
    let generation = be.generation;
    *be.test_device_states.lock().unwrap() = [DeviceState::Connecting, DeviceState::Running].into();
    let error = format!("{:#}", be.switch_to_empty_profile().await.unwrap_err());
    assert!(error.contains("has just been confirmed"), "{error}");
    assert!(error.ends_with("Run the command again"), "{error}");
    assert_eq!(files_in(&dir), before);
    assert_eq!(be.generation, generation, "the node was not stopped");
    assert_eq!(be.prefs.hostname.as_deref(), Some("un-host"));

    be.switch_to_empty_profile().await.unwrap();
    assert_ne!(be.current_profile, "default");
    let key = std::fs::read(dir.join("node.key.json")).unwrap();
    assert_eq!(key, b"a key");
    std::fs::remove_dir_all(dir).unwrap();
}

/// `switch remove` saves the list first. If it then cannot delete the key, the profile is whole again.
/// The error says how much is gone.
#[tokio::test]
async fn a_removal_that_cannot_be_saved_keeps_the_profile() {
    let partly = "is only partly removed. Run the command again";
    let without_key = "is only partly removed, and its node key is gone. Run the command again";
    // `waits`: the daemon has a key in memory that it could not save.
    for (case, has_key, waits, state) in [
        ("list", true, true, "was not removed"),
        ("key", true, true, "was not removed"),
        ("prefs", true, true, without_key),
        ("prefs", false, true, partly),
        ("prefs", false, false, "was not removed"),
        ("serve", false, false, partly),
    ] {
        let whole = matches!(case, "list" | "key");
        if whole && is_root() {
            continue;
        }
        let dir = std::env::temp_dir().join(format!("tailnetd-unsaved-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = backend_for(&dir);
        be.create_profile("work").await.unwrap();
        let work = dir.join("profiles/work");
        let key_path = work.join("node.key.json");
        if has_key {
            std::fs::write(&key_path, "a key").unwrap();
            std::fs::create_dir(work.join("netmap-cache")).unwrap();
            std::fs::write(work.join("netmap-cache/tka-chain"), "a chain").unwrap();
        }
        be.switch_profile("default").await.unwrap();
        // The key that a writer could not save, for the next `up`.
        let unsaved = |be: &Backend| be.unsaved_keys.lock().unwrap().contains_key(&key_path);
        if waits {
            let save = Box::new(|| Box::pin(async { true }) as _);
            be.unsaved_keys
                .lock()
                .unwrap()
                .insert(key_path.clone(), save);
        }
        // The cache and its Tailnet-Lock chain too.
        let before = files_in(&dir);
        let blocked = match case {
            "serve" => super::serve::config_path(&dir, "work"),
            _ => work.join("prefs.json"),
        };
        match case {
            "list" => mode(&dir, 0o500),
            "key" => mode(&work, 0o500),
            _ => {
                let _ = std::fs::remove_file(&blocked);
                std::fs::create_dir(&blocked).unwrap();
            }
        }
        let error = format!("{:#}", be.delete_profile("work").await.unwrap_err());
        match case {
            "list" => mode(&dir, 0o700),
            "key" => mode(&work, 0o700),
            _ => {}
        }
        let state = format!("Profile \"work\" {state}");
        assert!(
            error.ends_with(&state),
            "{case}, {has_key}, {waits}: {error}"
        );
        assert_eq!(unsaved(&be), whole, "{case}");
        if whole {
            assert_eq!(files_in(&dir), before, "{case}: {error}");
        } else {
            assert!(!key_path.exists());
            let name = blocked.file_name().unwrap().to_str().unwrap();
            assert!(error.contains(name), "{error}");
            std::fs::remove_dir(&blocked).unwrap();
        }
        // The profile is still listed, so the removal can be repeated.
        let removed = DeleteOutcome::Removed { id: "work".into() };
        assert_eq!(be.delete_profile("work").await.unwrap(), removed);
        assert!(!work.exists());
        let list = profile::load_profiles_file(&dir).await.unwrap();
        assert!(!list.profiles.contains_key("work"), "{case}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// What a crash leaves between the two steps of a save is no profile, and does not stop the next save.
#[tokio::test]
async fn a_file_that_was_only_prepared_is_no_profile() {
    let dir = std::env::temp_dir().join(format!("tailnetd-prepared-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let abcd = dir.join("profiles/abcd");
    std::fs::create_dir_all(&abcd).unwrap();
    for left in [
        abcd.join("prefs.json.tmp.1.0"),
        dir.join("profiles.json.tmp.1.1"),
        dir.join("current-profile.tmp.1.2"),
    ] {
        std::fs::write(left, "abcd").unwrap();
    }
    let mut be = Backend::load(&dir).await.unwrap();
    assert_eq!(be.current_profile, "default");
    assert!(!be.list_profiles().await.iter().any(|p| p.id == "abcd"));
    be.create_profile("abcd").await.unwrap();
    let be = Backend::load(&dir).await.unwrap();
    assert_eq!(be.current_profile, "abcd");
    std::fs::remove_dir_all(dir).unwrap();
}

/// A removal that stops halfway leaves the netmap cache with its Tailnet-Lock chain, but no key. A new login
/// of that profile starts only without them, also after a restart.
#[tokio::test]
async fn a_new_login_waits_until_the_files_of_a_lost_one_are_gone() {
    if is_root() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("tailnetd-old-chain-{}", std::process::id()));
    let work = dir.join("profiles/work");
    let cache = work.join("netmap-cache");
    if cache.exists() {
        mode(&cache, 0o700);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    let mut be = backend_for(&dir);
    be.create_profile("work").await.unwrap();
    std::fs::write(work.join("node.key.json"), "a key").unwrap();
    std::fs::create_dir(&cache).unwrap();
    let old = cache.join("old");
    std::fs::write(&old, "a chain").unwrap();
    be.switch_profile("default").await.unwrap();
    mode(&cache, 0o500);
    be.delete_profile("work").await.unwrap_err();
    assert!(old.exists() && !work.join("node.key.json").exists());

    let answer = watch::Sender::new(Answer::Accept);
    let server = control(answer.subscribe()).await;
    // Each start is a new daemon.
    let up = async || {
        let mut be = Backend::load(&dir).await.unwrap();
        be.switch_profile("work").await.unwrap();
        be.prefs.control_url = Some(server.clone());
        let be = Arc::new(Mutex::new(be));
        let done = drive_up(&be, None, None, UpOptions::default()).await;
        be.lock().await.stop_device().await;
        done
    };
    for _ in 0..2 {
        let error = format!("{:#}", up().await.unwrap_err());
        assert!(error.contains("netmap-cache"), "{error}");
        // With a new key, the next start could not tell that the files are old.
        assert!(old.exists() && !work.join("node.key.json").exists());
    }
    mode(&cache, 0o700);
    up().await.unwrap();
    assert!(!old.exists() && work.join("node.key.json").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

/// A key that is there, or that waits for its save, still has its login: the cache stays.
#[tokio::test]
async fn a_key_that_is_not_lost_keeps_the_files_of_its_login() {
    let node = Node::start("kept-cache").await;
    let mut be = node.be.lock().await;
    be.stop_device().await;
    let key_path = be.key_path.clone();
    let key = std::fs::read(&key_path).unwrap();
    let cache = profile::profile_netmap_cache_dir(&node.dir, profile::DEFAULT_PROFILE_ID);
    std::fs::create_dir_all(&cache).unwrap();
    let old = cache.join("old");
    std::fs::write(&old, "a chain").unwrap();

    std::fs::write(&key_path, "not a key").unwrap();
    be.begin_up(UpOptions::default(), None).await.err().unwrap();
    assert!(old.exists(), "damaged");

    std::fs::remove_file(&key_path).unwrap();
    std::fs::create_dir(&key_path).unwrap();
    be.begin_up(UpOptions::default(), None).await.err().unwrap();
    assert!(old.exists(), "unreadable");
    std::fs::remove_dir(&key_path).unwrap();

    let path = key_path.clone();
    let save = Box::new(move || {
        std::fs::write(&path, &key).unwrap();
        Box::pin(async { true }) as _
    });
    be.unsaved_keys.lock().unwrap().insert(key_path, save);
    drop(be);
    let up = drive_up(&node.be, None, None, UpOptions::default()).await;
    up.unwrap();
    assert!(old.exists(), "waits for its save");
    node.end().await;
}

/// A profile with a key and the login `login_server`, and a file in its netmap cache.
async fn with_a_login(
    name: &str,
    control_url: &str,
    login_server: Option<&str>,
) -> (Backend, PathBuf) {
    let dir = std::env::temp_dir().join(format!("tailnetd-moves-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut be = backend_for(&dir);
    let cache = profile::profile_netmap_cache_dir(&dir, profile::DEFAULT_PROFILE_ID);
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("old"), "a chain").unwrap();
    let key = tailscale::config::load_key_file(&be.key_path, Default::default()).await;
    key.unwrap();
    be.has_node_key = true;
    be.prefs.control_url = Some(control_url.to_owned());
    be.prefs.has_logged_in = login_server != Some("");
    be.prefs.login_server = login_server.map(str::to_owned);
    be.persist_prefs().await.unwrap();
    (be, cache)
}

fn to(server: &str) -> UpOptions {
    UpOptions {
        control_url: Some(server.to_owned()),
        ..UpOptions::default()
    }
}

/// Only a server that is known, and another one, ends the login of the old server.
#[tokio::test]
async fn only_another_server_clears_the_files_of_a_login() {
    const A: &str = "https://hs.example.com/";
    const B: &str = "https://other.example.com/";
    for (now, login, then, cleared) in [
        (A, Some(A), B, true),
        // An older release did not record the server.
        (A, None, B, true),
        (A, Some(A), "https://hs.example.com:8443", true),
        (A, Some(A), "https://hs.example.com", false),
        (A, Some(A), "https://HS.example.com:443", false),
        (A, Some(A), "https://user:password@hs.example.com", false),
        (
            "https://login.tailscale.com",
            Some("https://login.tailscale.com/"),
            "https://controlplane.tailscale.com",
            false,
        ),
        // Back to the first server, before the login on the other one is done.
        (B, Some(A), A, false),
        // No server has confirmed the key.
        (A, Some(""), B, false),
        (A, Some("no url"), B, false),
    ] {
        let (mut be, cache) = with_a_login("servers", now, login).await;
        drop(be.begin_up(to(then), None).await.unwrap());
        let gone = !cache.join("old").exists();
        assert_eq!(gone, cleared, "{login:?} at {now}, then {then}");
        std::fs::remove_dir_all(&be.state_dir).unwrap();
    }
    // The settings were lost, so the server of the login is not known.
    let (mut be, cache) = with_a_login("lost", A, None).await;
    be.prefs.control_server_lost = true;
    drop(be.begin_up(to(B), None).await.unwrap());
    assert!(cache.join("old").exists());
    std::fs::remove_dir_all(&be.state_dir).unwrap();
}

/// A move that is refused or cannot be saved changes nothing. A move whose old files cannot be deleted does
/// not start, also after a restart, until they are gone.
#[tokio::test]
async fn a_move_to_another_server_that_fails_keeps_the_files_or_tries_again() {
    if is_root() {
        return;
    }
    const A: &str = "http://127.0.0.1:1/";
    const B: &str = "http://127.0.0.1:2/";
    let (mut be, cache) = with_a_login("fails", A, Some(A)).await;
    let dir = be.state_dir.clone();
    let old = cache.join("old");
    let refused = UpOptions {
        expected_profile: Some("another".to_owned()),
        ..to(B)
    };
    be.begin_up(refused, None).await.err().unwrap();
    assert!(old.exists(), "refused");
    mode(&dir, 0o500);
    be.begin_up(to(B), None).await.err().unwrap();
    mode(&dir, 0o700);
    assert!(old.exists(), "not saved");
    assert_eq!(be.prefs.control_url.as_deref(), Some(A));

    mode(&cache, 0o500);
    let error = be.begin_up(to(B), None).await.err().unwrap();
    let error = format!("{error:#}");
    assert!(error.contains("another control server"), "{error}");
    // The way back is open, with the files of that login.
    let back = be.begin_up(to(A), None).await.unwrap();
    let device = super::build_device(&back, None).await.unwrap();
    device
        .shutdown(Some(std::time::Duration::from_secs(5)))
        .await;
    drop(back);
    assert!(old.exists(), "back");
    be.begin_up(to(B), None).await.err().unwrap();
    let mut be = Backend::load(&dir).await.unwrap();
    be.begin_up(UpOptions::default(), None).await.err().unwrap();
    assert!(old.exists());
    mode(&cache, 0o700);
    drop(be.begin_up(UpOptions::default(), None).await.unwrap());
    assert!(!old.exists());
    std::fs::remove_dir_all(dir).unwrap();
}

/// An older release did not record the server of a login. The policy can name another server as soon as the
/// daemon or a switch loads the profile, and the login still belongs to the server of the saved settings.
#[tokio::test]
async fn the_policy_does_not_hide_the_server_of_an_older_login() {
    const A: &str = "https://hs.example.com/";
    const B: &str = "https://other.example.com/";
    let policy = |server: &str| {
        let policy = serde_json::json!({ "LoginURL": server }).to_string();
        super::syspolicy::resolve_json_for_test(&policy).unwrap()
    };
    for by_switch in [false, true] {
        for set_first in [false, true] {
            for (server, cleared) in [(B, true), (A, false)] {
                let name = format!("switch: {by_switch}, set: {set_first}, to {server}");
                let (mut be, cache) = with_a_login("older", A, None).await;
                let dir = be.state_dir.clone();
                let mut be = if by_switch {
                    be.switch_to_empty_profile().await.unwrap();
                    be.test_sys_policy = Some(policy(server));
                    be.switch_profile(profile::DEFAULT_PROFILE_ID)
                        .await
                        .unwrap();
                    be
                } else {
                    LOAD_POLICY.set(Some(policy(server)));
                    let be = Backend::load(&dir).await.unwrap();
                    LOAD_POLICY.set(None);
                    be
                };
                assert_eq!(be.prefs.control_url.as_deref(), Some(server), "{name}");
                if set_first {
                    let set = super::SetOptions {
                        hostname: Some("a-name".to_owned()),
                        ..Default::default()
                    };
                    be.begin_set(set).await.unwrap();
                    let saved = std::fs::read(dir.join("prefs.json")).unwrap();
                    let saved: serde_json::Value = serde_json::from_slice(&saved).unwrap();
                    assert_eq!(saved["login_server"], A, "{name}");
                    let policy = be.test_sys_policy.take();
                    be = Backend::load(&dir).await.unwrap();
                    be.test_sys_policy = policy;
                }
                drop(be.begin_up(UpOptions::default(), None).await.unwrap());
                assert_eq!(!cache.join("old").exists(), cleared, "{name}");
                std::fs::remove_dir_all(dir).unwrap();
            }
        }
    }
}

/// A move to another server that fails after its settings are saved ends the build that is under way for the
/// old server. The command that started that build returns.
#[tokio::test]
async fn a_failed_move_ends_the_build_for_the_old_server() {
    if is_root() {
        return;
    }
    const A: &str = "http://127.0.0.1:1/";
    const B: &str = "http://127.0.0.1:2/";
    for (broken, why) in [
        ("cache", "another control server"),
        ("key", "node.key.json"),
    ] {
        let (mut be, cache) = with_a_login("in-flight", A, Some(A)).await;
        let (dir, key) = (be.state_dir.clone(), be.key_path.clone());
        let hold = hold_builds(&mut be).await;
        let be = Arc::new(Mutex::new(be));
        let first = tokio::spawn({
            let be = be.clone();
            async move { drive_up(&be, None, None, UpOptions::default()).await }
        });
        wait_for_bring_up_in_flight(&be).await;
        match broken {
            "cache" => mode(&cache, 0o500),
            _ => std::fs::write(&key, "no key").unwrap(),
        }
        let moved = drive_up(&be, None, None, to(B)).await.unwrap_err();
        let moved = format!("{moved:#}");
        assert!(moved.contains(why), "{moved}");
        assert!(!be.lock().await.bring_up_in_flight(), "{broken}");
        drop(hold);
        let first = tokio::time::timeout(std::time::Duration::from_secs(60), first).await;
        let first = first.expect("the first command returns").unwrap();
        let be = be.lock().await;
        assert!(be.device.is_none(), "{broken}: a node on the old server");
        assert_eq!(be.prefs.control_url.as_deref(), Some(B));
        let first = first.unwrap_err().to_string();
        assert!(first.contains("a newer start replaced"), "{first}");
        assert_eq!(cache.join("old").exists(), broken == "cache");
        mode(if broken == "cache" { &cache } else { &dir }, 0o700);
        drop(be);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// The server can confirm the login after the daemon asked for the last time, while the old device stops.
/// The files of the node then belong to that server.
#[tokio::test]
async fn a_login_that_is_confirmed_at_the_stop_counts_for_a_move() {
    use tailscale::DeviceState;
    const A: &str = "https://hs.example.com/";
    for (then, cleared) in [(Some(A), true), (None, false)] {
        let node = Node::start("confirmed-at-the-stop").await;
        let mut be = node.be.lock().await;
        let mut states = be.device.as_ref().unwrap().watch_state();
        let runs = states.wait_for(|state| matches!(state, DeviceState::Running));
        let runs = tokio::time::timeout(std::time::Duration::from_secs(60), runs).await;
        drop(runs.expect("the node runs").unwrap());
        // The login on record is an older one, on another server, and the daemon has not seen the new one.
        be.prefs.has_logged_in = true;
        be.prefs.login_server = Some(A.to_owned());
        *be.test_device_states.lock().unwrap() = [DeviceState::Connecting].into();
        let cache = profile::profile_netmap_cache_dir(&be.state_dir, &be.current_profile);
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("new"), "a chain").unwrap();
        drop(
            be.begin_up(then.map(to).unwrap_or_default(), None)
                .await
                .unwrap(),
        );
        assert_eq!(!cache.join("new").exists(), cleared, "{then:?}");
        be.test_device_states.lock().unwrap().clear();
        drop(be);
        node.end().await;
    }
}
