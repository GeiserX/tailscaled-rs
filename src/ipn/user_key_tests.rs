//! What becomes of the auth key of a login that is open, whoever gave it: the user, the environment or the
//! system policy. For the key of the config file, see [`file_key_tests`](super::file_key_tests). On a real
//! engine, against a control server on 127.0.0.1.

use std::time::Duration;

use tailscale::{DeviceState, RegistrationError};
use tokio::sync::watch;

use super::{
    Backend, UpOptions,
    alwayson::Actor,
    auto_start::{
        KeySource, LoginChange, OpenLogin, WARN_ENV_KEY_REFUSED, WARN_FILE_KEY_REFUSED,
        WARN_KEY_REFUSED, WARN_POLICY_KEY_REFUSED, WARN_USER_KEY_REFUSED,
    },
    drive_reload_config, drive_switch_profile, drive_up,
    late_start_tests::{Answer, Tailnet, control, control_for},
    profile, reconnect_now,
    restart_tests::{
        Daemon, LONG, SOON, down, next_build, node_with_an_expired_login, reload_with, set_shields,
    },
    tests::{ENV_AUTH_KEY, LogLines, POLICY_AUTH_KEY, builds_of, secret_marker, use_config},
};

const FILE: &str = "tskey-auth-FILE-secret";
const USER: &str = "tskey-auth-USER2-secret";
const ENV: &str = "tskey-auth-ENV-secret";
const POLICY: &str = "tskey-auth-POLICY-secret";

fn name_of(sent: Option<u64>) -> &'static str {
    let known = [
        ("file", FILE),
        ("user", USER),
        ("env", ENV),
        ("policy", POLICY),
    ];
    let known = known
        .iter()
        .find(|(_, key)| sent == Some(secret_marker(key)));
    match sent {
        None => "none",
        Some(_) => known.map_or("another", |(name, _)| name),
    }
}

fn set_env(key: Option<&str>) {
    ENV_AUTH_KEY.with(|k| *k.borrow_mut() = key.map(Into::into));
}

fn set_policy(key: Option<&str>) {
    POLICY_AUTH_KEY.with(|k| *k.borrow_mut() = key.map(Into::into));
}

type Open = (Daemon, String, watch::Sender<Answer>);

/// A start as the daemon makes it at boot, without a config file.
async fn boot(node: &Daemon) -> &'static str {
    let start = async || {
        let mut be = node.be.lock().await;
        be.stop_device().await;
        be.prefs.want_running = true;
        assert!(be.auto_start(None).await.unwrap());
    };
    name_of(next_build(node, start).await)
}

/// A node with an open login with the key of `source`, and a server that is away. `ended`: the node has a
/// login on record that the server has ended.
async fn open_login(name: &str, source: &str, ended: bool) -> Open {
    set_env(None);
    set_policy(None);
    let answer = watch::Sender::new(Answer::Accept);
    let (node, server) = if ended {
        node_with_an_expired_login(name, &answer).await
    } else {
        let server = control(answer.subscribe()).await;
        (Daemon::on_server(name, server.clone(), LONG).await, server)
    };
    answer.send_replace(Answer::Down);
    let sent = match source {
        "file" => name_of(reload_with(&node, &server, FILE).await),
        // The environment has a key too: it must not take the place of the user's.
        "user" => {
            set_env(Some(ENV));
            name_of(next_build(&node, async || node.up(Some(USER)).await).await)
        }
        "env" => {
            set_env(Some(ENV));
            boot(&node).await
        }
        _ => {
            set_policy(Some(POLICY));
            name_of(next_build(&node, async || node.up(None).await).await)
        }
    };
    assert_eq!(sent, source, "{name}");
    (node, server, answer)
}

/// The same after the server has refused the key, with the daemon's loop that sees it.
async fn refused_login(name: &str, source: &str, ended: bool) -> Open {
    let (node, server, answer) = open_login(name, source, ended).await;
    let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
    answer.send_replace(Answer::Refusal);
    node.until("refused", async |be| refusal(be).await.is_some())
        .await;
    loops.abort();
    answer.send_replace(Answer::Down);
    (node, server, answer)
}

/// What `tnet status` says about a refused key.
async fn refusal(be: &Backend) -> Option<String> {
    let health = be.status().await.health;
    health
        .into_iter()
        .find(|text| WARN_KEY_REFUSED.contains(&text.as_str()))
}

const WAYS: [&str; 7] = [
    "set",
    "up",
    "up --reset",
    "down, up",
    "engine ends",
    "always-on reconnect",
    "reload, no key in the file",
];

/// The key of the next build after `way`.
async fn build_again(node: &Daemon, server: &str, way: &str) -> &'static str {
    let sent = match way {
        "set" => {
            let shields_up = !node.be.lock().await.prefs.shields_up;
            set_shields(node, shields_up).await
        }
        "up" => next_build(node, async || node.up(None).await).await,
        "up --reset" => {
            let opts = UpOptions {
                reset: true,
                control_url: Some(server.to_owned()),
                ..UpOptions::default()
            };
            let up = async || drive_up(&node.be, None, None, opts).await.unwrap();
            next_build(node, up).await
        }
        "down, up" => {
            down(node).await;
            next_build(node, async || node.up(None).await).await
        }
        "engine ends" => {
            node.be.lock().await.restarts.first_wait = SOON;
            next_build(node, async || node.end_engine().await).await
        }
        "always-on reconnect" => {
            let armed = {
                let mut be = node.be.lock().await;
                be.down(Actor::Daemon).await.unwrap();
                be.on_permitted_disconnect(Some(Duration::ZERO));
                be.reconnect_tx.borrow().clone().expect("armed")
            };
            next_build(node, async || reconnect_now(&node.be, &armed).await).await
        }
        "reload, no key in the file" => {
            let shields_up = !node.be.lock().await.prefs.shields_up;
            let file = serde_json::json!({
                "version": "alpha0", "ServerURL": server, "Locked": false, "ShieldsUp": shields_up,
            });
            use_config(&mut *node.be.lock().await, &node.dir, &file.to_string());
            let reload = async || {
                drive_reload_config(&node.be).await.unwrap();
            };
            next_build(node, reload).await
        }
        _ => unreachable!(),
    };
    name_of(sent)
}

/// While the login is open, each way to build the node again sends the key once more, twice in a row too.
/// After a refusal none does, and the status says who gave the key.
async fn each_build(source: &str, ended: bool) {
    for (n, way) in WAYS.into_iter().enumerate() {
        // A config file is the only source of a key for its node, so the policy has no say there.
        let by_file = way.starts_with("reload");
        if by_file && source == "file" {
            continue;
        }
        let name = format!("each-{source}-{ended}-{n}");
        let what = format!("{source}, ended: {ended}, {way}");
        let (node, server, _answer) = open_login(&name, source, ended).await;
        let wanted = match by_file && source == "policy" {
            true => "none",
            false => source,
        };
        for turn in 0..2 {
            let sent = build_again(&node, &server, way).await;
            assert_eq!(sent, wanted, "{what}, turn {turn}");
        }
        node.end().await;

        let (node, server, _answer) = refused_login(&name, source, ended).await;
        let text = match source {
            "file" => WARN_FILE_KEY_REFUSED,
            "user" => WARN_USER_KEY_REFUSED,
            "env" => WARN_ENV_KEY_REFUSED,
            _ => WARN_POLICY_KEY_REFUSED,
        };
        for turn in 0..2 {
            let sent = build_again(&node, &server, way).await;
            assert_eq!(sent, "none", "{what}, refused, turn {turn}");
            let says = refusal(&*node.be.lock().await).await;
            assert_eq!(says.as_deref(), Some(text), "{what}, turn {turn}");
        }
        node.end().await;
    }
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_file_new_node() {
    each_build("file", false).await;
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_file_ended_login() {
    each_build("file", true).await;
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_user_new_node() {
    each_build("user", false).await;
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_user_ended_login() {
    each_build("user", true).await;
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_environment_new_node() {
    each_build("env", false).await;
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_environment_ended_login() {
    each_build("env", true).await;
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_policy_new_node() {
    each_build("policy", false).await;
}

#[tokio::test]
async fn each_build_gets_the_key_of_the_policy_ended_login() {
    each_build("policy", true).await;
}

/// Which key the first build gets, of those that are there: at boot, and for a `tnet up`.
#[tokio::test]
async fn the_order_of_the_keys_at_the_first_start() {
    // (at boot or `up`, a login on record, the keys that are there, the one that is sent)
    for (n, (start, login, keys, wanted)) in [
        ("boot", false, "file env policy", "file"),
        ("boot", true, "file env policy", "file"),
        ("boot", false, "env policy", "env"),
        ("boot", true, "env policy", "env"),
        ("boot", false, "policy", "policy"),
        // The saved login comes before the key of the policy.
        ("boot", true, "policy", "none"),
        ("boot", true, "", "none"),
        ("up", false, "user env policy", "user"),
        ("up", true, "user env policy", "user"),
        ("up", false, "env policy", "policy"),
        ("up", false, "env", "env"),
        ("up", true, "env policy", "none"),
    ]
    .into_iter()
    .enumerate()
    {
        let what = format!("{start}, login: {login}, {keys}");
        set_env(None);
        set_policy(None);
        let answer = watch::Sender::new(Answer::Accept);
        let server = control(answer.subscribe()).await;
        let node = Daemon::on_server(&format!("order-{n}"), server.clone(), LONG).await;
        if login {
            node.up(Some("tskey-auth-FIRST")).await;
            node.until("logged in", async |be| {
                be.current_device_state() == Some(DeviceState::Running)
            })
            .await;
            let mut be = node.be.lock().await;
            be.record_enrolment().await.unwrap();
            be.stop_device().await;
        }
        answer.send_replace(Answer::Down);
        set_env(keys.contains("env").then_some(ENV));
        set_policy(keys.contains("policy").then_some(POLICY));
        let sent = next_build(&node, async || {
            if start == "up" {
                node.up(keys.contains("user").then_some(USER)).await;
                return;
            }
            let mut be = node.be.lock().await;
            be.prefs.want_running = true;
            let file = keys.contains("file").then(|| FILE.into());
            if file.is_some() {
                let config = serde_json::json!({
                    "version": "alpha0", "ServerURL": server, "AuthKey": FILE,
                });
                use_config(&mut be, &node.dir, &config.to_string());
            }
            assert!(be.auto_start(file).await.unwrap());
        })
        .await;
        assert_eq!(name_of(sent), wanted, "{what}");
        node.end().await;
    }
    set_env(None);
    set_policy(None);
}

/// Only a key that a user gives, or a new one in the config file, takes the place of the key of an open
/// login. A key that turns up in the policy later does not, and neither does the one that the file had.
#[tokio::test]
async fn no_other_key_takes_the_place_of_the_one_of_an_open_login() {
    let (node, server, _answer) = open_login("place", "user", false).await;
    set_policy(Some(POLICY));
    for way in ["set", "up", "engine ends", "always-on reconnect"] {
        assert_eq!(build_again(&node, &server, way).await, "user", "{way}");
    }
    // The config file has a key that this node has not used.
    let sent = reload_with(&node, &server, FILE).await;
    assert_eq!(name_of(sent), "file", "a new key in the file");
    let sent = next_build(&node, async || node.up(Some(USER)).await).await;
    assert_eq!(name_of(sent), "user", "a key of the user");
    for _ in 0..2 {
        let sent = reload_with(&node, &server, FILE).await;
        assert_eq!(name_of(sent), "user", "the same key in the file");
    }
    let sent = reload_with(&node, &server, "tskey-auth-FILE2").await;
    assert_eq!(name_of(sent), "another", "another key in the file");
    node.end().await;
    set_env(None);
    set_policy(None);
}

/// A login that ends in another way than with the key drops the key too. Otherwise the daemon could send it
/// when that login ends, months later.
#[tokio::test]
async fn a_login_at_the_link_drops_the_key() {
    for source in ["user", "env", "policy"] {
        for then in [Answer::Accept, Answer::Approval] {
            let what = format!("{source}, {then:?}");
            let name = format!("by-link-{source}-{then:?}");
            let (node, server, answer) = open_login(&name, source, false).await;
            let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
            answer.send_replace(Answer::LoginUrl(1));
            node.until("a login link", async |be| {
                matches!(be.current_device_state(), Some(DeviceState::NeedsLogin(_)))
            })
            .await;
            // The server has not taken the key, and has not refused it either.
            assert!(node.be.lock().await.has_open_key(), "{what}");
            answer.send_replace(then);
            node.until("no open login", async |be| {
                be.prefs.has_logged_in && be.open_login.is_none()
            })
            .await;
            answer.send_replace(Answer::Down);
            for way in ["set", "up", "engine ends"] {
                let sent = build_again(&node, &server, way).await;
                assert_eq!(sent, "none", "{what}, {way}");
            }
            loops.abort();
            node.end().await;
        }
    }
    set_env(None);
    set_policy(None);
}

/// `up --auth-key` on a node whose login is good. The device gets the key, as before, and the key does not
/// stay after the first answer of the server, also if that comes only later.
#[tokio::test]
async fn a_key_for_a_node_with_a_good_login_does_not_stay() {
    for away in [false, true] {
        let answer = watch::Sender::new(Answer::Accept);
        let tailnet = watch::Sender::new(Tailnet::default());
        let server = control_for(answer.subscribe(), tailnet.clone()).await;
        let node = Daemon::on_server(&format!("good-{away}"), server.clone(), LONG).await;
        let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
        node.up(None).await;
        let state = async |wanted: DeviceState| {
            node.until("the state", async |be| {
                be.current_device_state().as_ref() == Some(&wanted)
            })
            .await;
        };
        state(DeviceState::Running).await;
        node.until("on record", async |be| be.prefs.has_logged_in)
            .await;
        if away {
            answer.send_replace(Answer::Down);
        }
        let sent = next_build(&node, async || node.up(Some(USER)).await).await;
        assert_eq!(name_of(sent), "user", "away: {away}");
        if away {
            assert_eq!(build_again(&node, &server, "set").await, "user");
            answer.send_replace(Answer::Accept);
        }
        node.until("no open login", async |be| be.open_login.is_none())
            .await;
        state(DeviceState::Running).await;
        // Months later.
        tailnet.send_modify(Tailnet::expire);
        state(DeviceState::Expired).await;
        for way in ["set", "up", "engine ends"] {
            let sent = build_again(&node, &server, way).await;
            assert_eq!(sent, "none", "away: {away}, {way}");
        }
        loops.abort();
        node.end().await;
    }
}

/// The login of a running node ends. The key of the environment, with which it had logged in, is not sent
/// again before the daemon starts again.
#[tokio::test]
async fn a_login_that_ends_later_does_not_bring_the_key_of_the_environment_back() {
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::new(Tailnet::default());
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("ends-later", server.clone(), LONG).await;
    let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
    set_env(Some(ENV));
    assert_eq!(boot(&node).await, "env");
    node.until("on record", async |be| {
        be.prefs.has_logged_in && be.current_device_state() == Some(DeviceState::Running)
    })
    .await;
    tailnet.send_modify(Tailnet::expire);
    node.until("ended", async |be| {
        be.current_device_state() == Some(DeviceState::Expired)
    })
    .await;
    for way in WAYS {
        assert_eq!(build_again(&node, &server, way).await, "none", "{way}");
    }
    assert_eq!(boot(&node).await, "env", "a new start of the daemon");
    loops.abort();
    node.end().await;
    set_env(None);
}

/// Only a clear no to the key counts as one. A server that is away, does not answer, fails or asks the node
/// to wait leaves the login open.
#[tokio::test]
async fn only_a_refusal_ends_the_use_of_the_key() {
    for (n, trouble) in [
        Answer::Down,
        Answer::Hold,
        Answer::Status(500),
        Answer::Status(502),
        Answer::Status(503),
        Answer::Status(429),
        Answer::Status(401),
    ]
    .into_iter()
    .enumerate()
    {
        let (node, server, answer) = open_login(&format!("trouble-{n}"), "user", false).await;
        let loops = tokio::spawn(super::enrolment_loop(node.be.clone()));
        answer.send_replace(trouble);
        // A device that asks this server at once.
        assert_eq!(build_again(&node, &server, "set").await, "user");
        tokio::time::sleep(Duration::from_millis(700)).await;
        {
            let be = node.be.lock().await;
            assert!(be.has_open_key(), "{trouble:?}");
            assert_eq!(refusal(&be).await, None, "{trouble:?}");
        }
        assert_eq!(
            build_again(&node, &server, "set").await,
            "user",
            "{trouble:?}"
        );
        loops.abort();
        node.end().await;
    }
    set_env(None);
}

/// After a refusal another key is a new one, and the same key is not. The daemon sends a new key by itself
/// only if it is of the same source.
#[tokio::test]
async fn after_a_refusal_only_another_key_is_sent() {
    // A key of the policy.
    let (node, server, _answer) = refused_login("new-policy", "policy", false).await;
    for way in ["set", "up", "engine ends", "always-on reconnect"] {
        assert_eq!(build_again(&node, &server, way).await, "none", "{way}");
    }
    set_policy(Some("tskey-auth-POLICY2"));
    assert_eq!(build_again(&node, &server, "set").await, "another");
    assert_eq!(refusal(&*node.be.lock().await).await, None);
    node.end().await;

    // The policy after a key of the user: only when a user runs `up`.
    let (node, server, _answer) = refused_login("then-policy", "user", false).await;
    set_policy(Some(POLICY));
    for (way, sent) in [
        ("set", "none"),
        ("engine ends", "none"),
        ("always-on reconnect", "none"),
        ("up", "policy"),
        ("set", "policy"),
    ] {
        assert_eq!(build_again(&node, &server, way).await, sent, "{way}");
    }
    node.end().await;

    // The file after a key of the user.
    let (node, server, _answer) = refused_login("then-file", "user", true).await;
    let sent = reload_with(&node, &server, FILE).await;
    assert_eq!(name_of(sent), "file");
    node.end().await;

    // A user who gives the same key again means it.
    let (node, _server, _answer) = refused_login("once-more", "user", false).await;
    let sent = next_build(&node, async || node.up(Some(USER)).await).await;
    assert_eq!(name_of(sent), "user");
    assert_eq!(refusal(&*node.be.lock().await).await, None);
    node.end().await;
    set_env(None);
    set_policy(None);
}

/// Another profile gets a login while the daemon's own start with the key of the policy is open. From then
/// on the daemon does not enrol this profile by itself, so the next build does not get the key. A user who
/// ran `up` has chosen this profile.
#[tokio::test]
async fn the_policy_is_asked_again_before_each_build() {
    for by_user in [false, true] {
        let what = format!("by a user: {by_user}");
        set_env(None);
        set_policy(Some(POLICY));
        let answer = watch::Sender::new(Answer::Down);
        let server = control(answer.subscribe()).await;
        let node = Daemon::on_server(&format!("gate-{by_user}"), server.clone(), LONG).await;
        let first = match by_user {
            true => name_of(next_build(&node, async || node.up(None).await).await),
            false => boot(&node).await,
        };
        assert_eq!(first, "policy", "{what}");
        assert_eq!(build_again(&node, &server, "set").await, "policy", "{what}");

        let (prefs, _) = profile::profile_paths(&node.dir, "abcd");
        std::fs::create_dir_all(prefs.parent().unwrap()).unwrap();
        let other = crate::prefs::Prefs {
            has_logged_in: true,
            ..Default::default()
        };
        other.save(&prefs).await.unwrap();
        let wanted = if by_user { "policy" } else { "none" };
        for way in ["set", "engine ends"] {
            let sent = build_again(&node, &server, way).await;
            assert_eq!(sent, wanted, "{what}, {way}");
        }
        node.end().await;
    }

    // An administrator who removes the key wants no login with it.
    let (node, server, _answer) = open_login("gate-removed", "policy", false).await;
    set_policy(None);
    assert_eq!(build_again(&node, &server, "set").await, "none");
    node.end().await;
}

/// The server refuses the key of the policy, and the daemon sees that only when it stops the device for the next
/// build. The refusal is for that key: a new one in the policy is sent, and it does not count as refused.
#[tokio::test]
async fn a_refusal_at_the_stop_is_not_for_a_new_key_of_the_policy() {
    for way in ["set", "up", "always-on reconnect"] {
        for (policy, wanted) in [("tskey-auth-POLICY2", "another"), (POLICY, "none")] {
            let what = format!("{way}, {wanted}");
            // No loop runs here that could see the refusal earlier.
            let (node, server, answer) = open_login("at-the-stop", "policy", false).await;
            answer.send_replace(Answer::Refusal);
            node.until("refused", async |be| {
                let state = be.current_device_state();
                matches!(
                    state,
                    Some(DeviceState::Failed(RegistrationError::AuthRejected(_)))
                )
            })
            .await;
            assert!(node.be.lock().await.has_open_key(), "{what}: seen before");
            set_policy(Some(policy));
            let sent = build_again(&node, &server, way).await;
            assert_eq!(sent, wanted, "{what}");
            let be = node.be.lock().await;
            assert_eq!(be.has_open_key(), wanted == "another", "{what}");
            assert_eq!(refusal(&be).await.is_some(), wanted == "none", "{what}");
            drop(be);
            node.end().await;
        }
    }
    set_policy(None);
}

/// A switch that fails leaves the node and its key on the old profile. One that works drops the key, and the
/// other profile does not get it.
#[tokio::test]
async fn a_switch_does_not_carry_the_key_to_another_profile() {
    let (node, server, _answer) = open_login("switch", "user", false).await;
    set_env(None);
    let work = {
        let mut be = node.be.lock().await;
        // Prefs that cannot be read refuse the switch.
        let (prefs, key) = profile::profile_paths(&node.dir, "abcd");
        std::fs::create_dir_all(prefs.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&prefs).unwrap();
        let list = serde_json::json!({ "profiles": { "abcd": { "name": "work" } } });
        std::fs::write(profile::profiles_file_path(&node.dir), list.to_string()).unwrap();
        let failed = be.switch_profile("abcd").await.unwrap_err();
        let failed = format!("{failed:#}");
        assert!(failed.contains("The node stays on profile"), "{failed}");
        assert_eq!(be.current_profile, profile::DEFAULT_PROFILE_ID);
        std::fs::remove_dir(&prefs).unwrap();
        // The other profile has a login on the same server, and wants to be up.
        std::fs::copy(&be.key_path, key).unwrap();
        let other = crate::prefs::Prefs {
            has_logged_in: true,
            want_running: true,
            control_url: Some(server.clone()),
            ..Default::default()
        };
        other.save(&prefs).await.unwrap();
        profile::profile_netmap_cache_dir(&node.dir, "abcd")
    };
    assert_eq!(build_again(&node, &server, "set").await, "user", "failed");

    drive_switch_profile(&node.be, "abcd").await.unwrap();
    node.until("the other profile is up", async |be| be.device.is_some())
        .await;
    node.up(None).await;
    let shields = super::SetOptions {
        shields_up: Some(true),
        ..Default::default()
    };
    super::drive_set(&node.be, shields).await.unwrap();
    let sent: Vec<_> = builds_of(&work).iter().map(|(_, key)| *key).collect();
    assert!(
        sent.len() >= 3 && sent.iter().all(Option::is_none),
        "{sent:?}"
    );

    drive_switch_profile(&node.be, profile::DEFAULT_PROFILE_ID)
        .await
        .unwrap();
    let sent = next_build(&node, async || node.up(None).await).await;
    assert_eq!(name_of(sent), "none", "back again");
    node.end().await;
}

/// The key goes only to the server that it was given for, and does not come back from another one.
#[tokio::test]
async fn another_server_does_not_get_the_key() {
    for source in ["user", "policy"] {
        let (node, server, answer) = open_login(&format!("moved-{source}"), source, false).await;
        set_env(None);
        set_policy(None);
        let other = control(answer.subscribe()).await;
        for control_url in [other, server] {
            let opts = UpOptions {
                control_url: Some(control_url),
                ..UpOptions::default()
            };
            let up = async || drive_up(&node.be, None, None, opts).await.unwrap();
            assert_eq!(name_of(next_build(&node, up).await), "none", "{source}");
        }
        node.end().await;
    }
}

/// `up --force-reauth` ends the open login and its key.
#[tokio::test]
async fn a_forced_login_drops_the_key() {
    for ended in [false, true] {
        let (node, server, _answer) = open_login(&format!("force-{ended}"), "user", ended).await;
        set_env(None);
        let opts = UpOptions {
            force_reauth: true,
            ..UpOptions::default()
        };
        let up = async || drive_up(&node.be, None, None, opts).await.unwrap();
        assert_eq!(name_of(next_build(&node, up).await), "none", "{ended}");
        assert_eq!(build_again(&node, &server, "set").await, "none", "{ended}");
        node.end().await;
    }
}

/// An `up` with a key that is refused at once leaves the open login as it was, also its refusal.
#[tokio::test]
async fn an_up_that_fails_changes_nothing() {
    for refused in [false, true] {
        let name = format!("fails-{refused}");
        let (node, server, _answer) = match refused {
            true => refused_login(&name, "env", false).await,
            false => open_login(&name, "env", false).await,
        };
        let opts = UpOptions {
            expected_profile: Some("another".to_owned()),
            ..UpOptions::default()
        };
        let up = drive_up(&node.be, Some(USER.into()), None, opts).await;
        up.unwrap_err();
        let says = refusal(&*node.be.lock().await).await;
        assert_eq!(says.is_some(), refused);
        let wanted = if refused { "none" } else { "env" };
        assert_eq!(build_again(&node, &server, "set").await, wanted);
        node.end().await;
    }
    set_env(None);
}

/// No text of the daemon and no file has the key, while its login is open and after a refusal.
#[tokio::test]
async fn no_text_and_no_file_has_the_key() {
    fn files(dir: &std::path::Path, found: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => files(&path, found),
                false => found.push((path.clone(), std::fs::read(&path).unwrap())),
            }
        }
    }
    let has = |text: &[u8]| text.windows(6).any(|part| part == b"secret");
    assert!(has(USER.as_bytes()), "each key of this file has that word");
    for source in ["file", "user", "env", "policy"] {
        let logs = LogLines::default();
        let guard = logs.capture();
        for refused in [false, true] {
            let name = format!("hidden-{source}-{refused}");
            let (node, server, _answer) = match refused {
                true => refused_login(&name, source, true).await,
                false => open_login(&name, source, true).await,
            };
            build_again(&node, &server, "set").await;
            let mut be = node.be.lock().await;
            be.save_prefs().await;
            let status = be.status().await;
            let mut texts = vec![
                format!("{:?}", be.open_login),
                format!("{status:?}"),
                serde_json::to_string(&status).unwrap(),
                format!("{:?}", be.prefs),
            ];
            // A start that fails with the key in its error.
            be.stop_device().await;
            let key = [
                ("file", FILE),
                ("user", USER),
                ("env", ENV),
                ("policy", POLICY),
            ];
            let key = key.iter().find(|(name, _)| *name == source).unwrap().1;
            be.record_failed_start(&anyhow::anyhow!("no such key: {key}"), None);
            texts.push(be.failed_start_health().unwrap());
            for text in texts {
                assert!(!has(text.as_bytes()), "{name}: {text}");
            }
            let mut found = vec![];
            files(&node.dir, &mut found);
            assert!(found.len() >= 2, "{name}: {found:?}");
            for (path, text) in found {
                // The config file is the user's own.
                let own = path.file_name().unwrap() == "config.json";
                assert!(own || !has(&text), "{name}: {}", path.display());
            }
            drop(be);
            node.end().await;
        }
        drop(guard);
        let text = logs.text();
        assert!(
            text.contains("engine started"),
            "{source}: the log has lines"
        );
        assert!(!has(text.as_bytes()), "{source}: {text}");
    }
    set_env(None);
    set_policy(None);
}

/// Neither the key nor the credentials of the server show in a debug text, whoever gave the key.
#[test]
fn a_debug_text_of_no_source_has_a_key() {
    let server = "https://user:password@hs.example.com".parse().unwrap();
    for from in [
        KeySource::File,
        KeySource::User,
        KeySource::Environment,
        KeySource::Policy { by_user: true },
    ] {
        let login = OpenLogin::new(USER.into(), from, &server, true);
        let change = LoginChange::Read {
            login: Some(Some(login.clone())),
            renews: false,
            seen: Some(FILE.into()),
        };
        for text in [format!("{login:?}"), format!("{change:?}")] {
            assert!(text.contains("hs.example.com"), "{text}");
            for secret in ["secret", "password"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }
}
