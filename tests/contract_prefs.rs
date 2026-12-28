//! `prefs.json` outlives the program that wrote it. A key that is missing gets its default, so a key
//! with a new name does not fail: the next start loses the setting. `tests/golden/prefs.json` holds a
//! file with every key, and none of them at its default. `tests/golden/prefs-default.json` holds what a
//! missing key gives, and `tests/golden/prefs-null.txt` what a key gives that is `null`.
//!
//! A file that does not load costs the node all its settings, because `Prefs::load` then gives the
//! defaults. So a file from a later version, with a key that this one does not know, must load.
//!
//! How to update the files: `tests/support/golden.rs`. A `-` line in the diff is a setting that
//! nodes lose when they update, unless `Prefs` still reads the old name.

#[path = "support/golden.rs"]
mod golden;

use serde_json::Value;
use tailscale::NetfilterMode;
use tailscaled_rs::prefs::{Prefs, is_synology};

/// No `..Default::default()`: a new setting does not compile until it is here.
fn every_setting() -> Prefs {
    Prefs {
        want_running: true,
        logged_out: true,
        control_url: Some("https://control.example".into()),
        hostname: Some("host".into()),
        ephemeral: true,
        accept_routes: true,
        accept_dns: false,
        shields_up: true,
        exit_node: Some("100.64.0.9".into()),
        auto_exit_node: Some("any".into()),
        exit_node_id: Some("nStable".into()),
        advertise_exit_node: true,
        advertise_routes: vec!["192.0.2.0/24".into()],
        advertise_tags: vec!["tag:web".into()],
        ssh_enabled: true,
        advertise_app_connector: true,
        auto_update_apply: Some(true),
        auto_update_check: false,
        operator_user: Some("alice".into()),
        node_nickname: Some("nick".into()),
        posture_checking: true,
        run_web_client: true,
        exit_node_allow_lan_access: true,
        snat_subnet_routes: false,
        stateful_filtering: true,
        netfilter_mode: NetfilterMode::NoDivert,
        taildrop_dir: Some("/var/taildrop".into()),
        tun_enabled: true,
        tun_name: Some("tun9".into()),
        tun_mtu: Some(1400),
        has_logged_in: true,
        // Only this port has these four. Go keeps the prefs and the key in one value and needs no marks,
        // so no Go value stands behind them in the golden file. They are left out unless they are set.
        login_server: Some("https://login.example/".into()),
        no_key: true,
        control_server_lost: true,
        started_after_loss: true,
    }
}

/// What `save` writes, by way of a real file.
async fn saved(name: &str, prefs: &Prefs) -> String {
    let file = format!("tnd-prefs-{}-{name}.json", std::process::id());
    let path = std::env::temp_dir().join(file);
    prefs.save(&path).await.expect("save");
    let text = std::fs::read_to_string(&path).expect("read the saved file");
    let _ = std::fs::remove_file(path);
    text.trim_end().to_owned() + "\n"
}

/// What `load` makes of a file with `text`.
async fn loaded(name: &str, text: &str) -> Prefs {
    let file = format!("tnd-prefs-{}-{name}.json", std::process::id());
    let path = std::env::temp_dir().join(file);
    std::fs::write(&path, text).expect("write");
    let prefs = Prefs::load(&path).await.expect("load");
    let _ = std::fs::remove_file(path);
    prefs
}

#[tokio::test]
async fn golden_prefs_file_keeps_every_setting() {
    let text = saved("all", &every_setting()).await;
    golden::check("prefs.json", &text);
    let back = loaded("all-back", &text).await;
    assert_eq!(format!("{back:?}"), format!("{:?}", every_setting()));
}

#[tokio::test]
async fn golden_prefs_defaults_fill_missing_keys() {
    let empty = loaded("empty", "{}").await;
    let mut text = saved("default", &empty).await;
    if is_synology() {
        // The one default that depends on the host. The file has the default of the other hosts.
        let [off, on] = ["off", "on"].map(|mode| format!("\"netfilter_mode\": \"{mode}\""));
        assert!(text.contains(&off), "{text}");
        text = text.replace(&off, &on);
    }
    golden::check("prefs-default.json", &text);

    // One key at a time: the other keys keep their value, and this one gets its default.
    let all: Value = serde_json::to_value(every_setting()).unwrap();
    let default: Value = serde_json::to_value(&empty).unwrap();
    for key in all.as_object().unwrap().keys() {
        assert_ne!(all[key], default[key], "{key}: give it another value");
        let mut without = all.clone();
        without.as_object_mut().unwrap().remove(key);
        let back = loaded("one", &without.to_string()).await;
        let mut back = serde_json::to_value(back).unwrap();
        assert_eq!(back[key], default[key], "{key} is missing");
        back.as_object_mut().unwrap().remove(key);
        assert_eq!(back, without, "{key} is missing");
    }
}

#[tokio::test]
async fn golden_prefs_keys_that_can_be_null() {
    let all = serde_json::to_value(every_setting()).unwrap();
    let mut lines =
        "# What a key gives that is null. Any other key: the whole file does not load.\n"
            .to_owned();
    for key in all.as_object().unwrap().keys() {
        let mut null = all.clone();
        null[key] = Value::Null;
        let back = loaded("null", &null.to_string()).await;
        let back = serde_json::to_value(back).unwrap();
        // If the file did not load, every key has its default.
        let mut others = back.clone();
        others[key] = Value::Null;
        if others == null {
            lines += &format!("{key} = {}\n", back[key]);
        }
    }
    golden::check("prefs-null.txt", &lines);
}

#[tokio::test]
async fn a_key_from_a_later_version_is_ignored() {
    let all = serde_json::to_value(every_setting()).unwrap();
    let mut later = all.clone();
    later["from_a_later_version"] = serde_json::json!({ "a": [1] });
    let back = loaded("later", &later.to_string()).await;
    assert_eq!(serde_json::to_value(back).unwrap(), all);
}
