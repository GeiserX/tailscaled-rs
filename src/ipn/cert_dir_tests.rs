//! The folder for certificates, `<state dir>/certs`. The configuration comes from the daemon's own
//! [`Backend::build_config`], and the node runs on a real engine, against a control server on 127.0.0.1.

use std::path::PathBuf;

use super::{Backend, alwayson::Actor, profile};

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tailnetd-certs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// All profiles have the same folder. A logout and the end of a profile leave what is in it, as in Go.
#[tokio::test]
async fn every_profile_uses_one_certificate_folder_that_stays() {
    let dir = fresh_dir("profiles");
    let certs = dir.join("certs");
    let mut be = Backend::load(&dir).await.unwrap();
    let folder = async |be: &Backend| be.build_config().await.unwrap().cert_dir;
    assert_eq!(folder(&be).await.as_deref(), Some(certs.as_path()));
    be.create_profile("work").await.unwrap();
    assert_eq!(folder(&be).await.as_deref(), Some(certs.as_path()));
    assert!(!certs.exists(), "nothing makes the folder before an order");

    std::fs::create_dir(&certs).unwrap();
    let stored = certs.join("node.tail.ts.net.pem");
    std::fs::write(&stored, "a certificate").unwrap();
    be.logout(Actor::Operator { reason: None }).await.unwrap();
    assert!(stored.is_file(), "after a logout");
    be.switch_profile(profile::DEFAULT_PROFILE_ID)
        .await
        .unwrap();
    be.delete_profile("work").await.unwrap();
    assert!(stored.is_file(), "after the end of a profile");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// These tests start a node that could get a certificate. None may order one, as the engine would ask the
/// real Let's Encrypt: see [`with_no_orders`](node::with_no_orders).
#[cfg(feature = "acme")]
mod node {
    use std::{path::Path, sync::Arc, time::Duration};

    use serde_json::{Value, json};
    use tokio::sync::{Mutex, watch};

    use super::{super::UpOptions, *};
    use crate::{
        ipn::{
            drive_up,
            late_start_tests::{Answer, control_with_map},
            tests::LogLines,
        },
        localapi::Response,
    };

    /// The name of the first node of the test server.
    const NAME: &str = "node1.tail.ts.net";
    const IN_TIME: Duration = Duration::from_secs(40);

    /// A daemon in `dir` whose node cannot order a certificate. An order first reads the ACME account key
    /// that the node's key file has, and this one is no key. So the order ends there, before its first
    /// request. This does not depend on the certificate folder.
    pub(super) async fn with_no_orders(dir: &Path, server: String) -> Backend {
        let mut be = Backend::load(dir).await.unwrap();
        be.prefs.control_url = Some(server);
        be.build_config().await.unwrap(); // makes the key file
        let file = std::fs::read(&be.key_path).unwrap();
        let mut file: Value = serde_json::from_slice(&file).unwrap();
        file["key_state"]["acme_account_key"] = json!([0]);
        std::fs::write(&be.key_path, file.to_string()).unwrap();
        orders_are_blocked(&be).await;
        be
    }

    async fn orders_are_blocked(be: &Backend) {
        let keys = be.build_config().await.unwrap().key_state;
        let account = keys.acme_account_key.expect("an account key");
        assert_eq!(account.as_slice(), [0], "an order could start");
    }

    async fn up(be: &Arc<Mutex<Backend>>) {
        let key = Some("tskey-auth-TEST".to_owned().into());
        let up = drive_up(be, key, None, UpOptions::default());
        tokio::time::timeout(IN_TIME, up).await.unwrap().unwrap();
        let dev = be.lock().await.device_handle().unwrap();
        let node = tokio::time::timeout(IN_TIME, dev.self_node()).await;
        assert_eq!(node.unwrap().unwrap().fqdn(false), NAME);
    }

    async fn until(what: &str, is: impl Fn() -> bool) {
        let seen = async {
            while !is() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let seen = tokio::time::timeout(IN_TIME, seen).await;
        seen.unwrap_or_else(|_| panic!("never: {what}"));
    }

    async fn certificate(be: &Backend) -> Result<(String, String), String> {
        let dev = be.device_handle().unwrap();
        let answer = Backend::cert_pair(&dev, NAME, None);
        match tokio::time::timeout(IN_TIME, answer).await.unwrap() {
            Response::Cert { cert_pem, key_pem } => Ok((cert_pem, key_pem)),
            Response::Error { message } => Err(message),
            other => panic!("{other:?}"),
        }
    }

    /// A start without a request for a certificate makes no folder. After a restart the node gives out the
    /// certificate that is stored there, also while control does not answer. The engine orders nothing
    /// before control has answered in this run, which is a second reason why no order can start here.
    #[tokio::test]
    async fn a_restart_keeps_the_certificate() {
        let dir = fresh_dir("restart");
        let certs = dir.join("certs");
        let answer = watch::Sender::new(Answer::Accept);
        let map = json!({"Node": {"CapMap": {"cache-network-maps": null}}});
        let server = control_with_map(answer.subscribe(), map).await;
        let be = Arc::new(Mutex::new(with_no_orders(&dir, server).await));
        up(&be).await;
        let saved = profile::profile_netmap_cache_dir(&dir, profile::DEFAULT_PROFILE_ID);
        until("the network map is saved", || {
            saved.join("netmap.json").is_file()
        })
        .await;
        be.lock().await.stop_device().await;
        drop(be);
        assert!(!certs.exists(), "nobody asked for a certificate");

        answer.send_replace(Answer::Down);
        let mut be = Backend::load(&dir).await.unwrap();
        orders_are_blocked(&be).await;
        assert!(be.auto_start(None).await.unwrap());
        let refused = certificate(&be).await.unwrap_err();
        assert!(refused.contains("has not sent a network map"), "{refused}");
        assert!(!certs.exists(), "there was no order");
        be.stop_device().await;
        drop(be);

        let made = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
        let (chain, key) = (made.cert.pem(), made.key_pair.serialize_pem());
        std::fs::create_dir(&certs).unwrap();
        std::fs::write(certs.join(format!("{NAME}.pem")), format!("{key}{chain}")).unwrap();
        let mut be = Backend::load(&dir).await.unwrap();
        orders_are_blocked(&be).await;
        assert!(be.auto_start(None).await.unwrap());
        assert_eq!(certificate(&be).await, Ok((chain, key)));

        be.stop_device().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// If the folder cannot be made, the node still comes up, but it gets no certificate and orders none, as
    /// in Go. `tnet cert` names the path. So does the log once, for whoever only uses HTTPS with `serve`.
    #[tokio::test]
    async fn an_unusable_folder_is_named_and_the_node_still_starts() {
        let dir = fresh_dir("unusable");
        let certs = dir.join("certs");
        std::fs::write(&certs, "a file in the place of the folder").unwrap();
        let answer = watch::Sender::new(Answer::Accept);
        let server = control_with_map(answer.subscribe(), json!({})).await;
        let be = Arc::new(Mutex::new(with_no_orders(&dir, server).await));
        let log = LogLines::default();
        let _guard = log.capture();
        up(&be).await;

        let path = certs.join(format!("{NAME}.pem")).display().to_string();
        let site = format!("{NAME}:443");
        let https = json!({
            "TCP": {"443": {"HTTPS": true}},
            "Web": {site: {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9"}}}},
        });
        let https = serde_json::from_value(https).unwrap();
        be.lock().await.set_serve_config(&https).await.unwrap();
        until("serve gives up", || {
            log.text().contains("the web ports are not served")
        })
        .await;
        let text = log.text();
        let named: Vec<_> = text.lines().filter(|line| line.contains(&path)).collect();
        assert_eq!(named.len(), 1, "{text}");
        assert!(named[0].contains("WARN"), "{named:?}");
        assert!(named[0].contains("no certificate"), "{named:?}");

        let mut be = be.lock().await;
        let refused = certificate(&be).await.unwrap_err();
        assert!(refused.contains(&path), "{refused}");
        assert!(be.status().await.self_ipv4.is_some(), "the node is up");
        be.stop_device().await;
        assert!(certs.is_file(), "it is left as it was");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
