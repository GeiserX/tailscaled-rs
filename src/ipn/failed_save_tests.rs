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
    tests::{Files, backend_for, files_in},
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
        be.switch_profile("default").await.unwrap();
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
            let node = Node::start("switch").await;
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
            assert_eq!(be.current_profile, "default", "{what}");
            assert!(
                error.ends_with("The node stays on profile \"default\"")
                    || broken == Broken::File("profiles.json"),
                "{what}: {error}"
            );
            drop(be);
            // Nothing is in the way of the next try.
            node.run(command).await.expect(&what);
            assert_ne!(node.be.lock().await.current_profile, "default", "{what}");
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
    for broken in [Broken::ReadOnly, Broken::File("prefs.json")] {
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
        std::fs::write(&be.key_path, "a key").unwrap();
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
            left.remove(Path::new("node.key.json")).unwrap();
            assert!(
                error.contains("the key of its unfinished login is deleted"),
                "{error}"
            );
        }
        assert_eq!(saved(&dir), left, "{broken:?}: {error}");
        assert_eq!(be.prefs.hostname.as_deref(), Some("un-host"));
        be.switch_to_empty_profile().await.unwrap();
        assert_eq!(be.prefs.hostname, None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// `switch remove` saves the list first. If it then cannot delete the key, the profile is whole again.
#[tokio::test]
async fn a_removal_that_cannot_be_saved_keeps_the_profile() {
    for (case, whole) in [("list", true), ("key", true), ("prefs", false)] {
        if whole && is_root() {
            continue;
        }
        let dir = std::env::temp_dir().join(format!("tailnetd-unsaved-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = backend_for(&dir);
        be.create_profile("work").await.unwrap();
        let work = dir.join("profiles/work");
        std::fs::write(work.join("node.key.json"), "a key").unwrap();
        be.switch_profile("default").await.unwrap();
        let before = saved(&dir);
        let prefs = work.join("prefs.json");
        match case {
            "list" => mode(&dir, 0o500),
            "key" => mode(&work, 0o500),
            _ => {
                std::fs::remove_file(&prefs).unwrap();
                std::fs::create_dir(&prefs).unwrap();
            }
        }
        let error = format!("{:#}", be.delete_profile("work").await.unwrap_err());
        match case {
            "list" => mode(&dir, 0o700),
            "key" => mode(&work, 0o700),
            _ => {}
        }
        if whole {
            assert_eq!(saved(&dir), before, "{case}: {error}");
            let kept = "Profile \"work\" was not removed";
            assert!(error.ends_with(kept), "{error}");
        } else {
            assert!(!work.join("node.key.json").exists());
            assert!(error.contains("prefs.json"), "{error}");
            assert!(error.contains("has lost its node key"), "{error}");
            std::fs::remove_dir(&prefs).unwrap();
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
