//! The `Lock...` requests on real engine nodes, against a control server on 127.0.0.1 that holds a
//! real lock. The server checks every signature it gets, and the nodes check everything it sends.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tailscale::Device;
use tokio::sync::{Mutex, watch};
use ts_tka::{Aum, AumHash, Authority, MemAumStore, SyncOffer};

use super::{
    Backend, UpOptions,
    diag::encode_hex,
    drive_up,
    late_start_tests::{Answer, Tailnet, control_for, login_url},
    lock::command,
    profile,
    tests::backend_for,
};
use crate::localapi::{
    KEY_NEEDS_SIGNATURE, LOCK_NOT_TRUSTED, LockReport, LockTrustedKey, Request, Response,
    StatusReport,
};

/// Tailnet Lock as control keeps it.
#[derive(Default)]
pub(super) struct Lock {
    /// The first change of a lock that is not on yet.
    genesis: Option<Aum>,
    chain: Option<Chain>,
    /// Per node key.
    signatures: BTreeMap<String, Vec<u8>>,
    /// The secret that turned the lock off.
    disabled_with: Option<Vec<u8>>,
    /// The secret for support.
    support: Vec<u8>,
}

struct Chain {
    authority: Authority,
    store: MemAumStore,
    genesis: Aum,
}

fn bytes(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().unwrap_or_default()).unwrap()
}

fn hash(value: &Value) -> Result<AumHash, String> {
    AumHash::from_base32(value.as_str().unwrap_or_default()).ok_or("not a hash".to_string())
}

fn text(e: ts_tka::TkaError) -> String {
    e.to_string()
}

impl Chain {
    fn authorizes(&self, node_key: &str, signature: &[u8]) -> Result<(), String> {
        let node: tailscale::keys::NodePublicKey = node_key.parse().unwrap();
        self.authority
            .node_key_authorized(&node.to_bytes(), signature)
            .map_err(text)
    }
}

impl Lock {
    /// `TKAInfo` of a network map.
    pub(super) fn info(&self) -> Value {
        match &self.chain {
            Some(_) if self.disabled_with.is_some() => json!({"Head": "", "Disabled": true}),
            Some(chain) => json!({"Head": chain.authority.head().to_base32(), "Disabled": false}),
            None => Value::Null,
        }
    }

    /// `KeySignature` of a node in a network map.
    pub(super) fn signature(&self, node_key: &Value) -> Value {
        let signature = self.signatures.get(node_key.as_str().unwrap());
        signature.map_or(Value::Null, |signature| STANDARD.encode(signature).into())
    }

    /// Answer `/machine/tka/<path>`. `nodes` are the node key and the tailnet lock key of each node.
    pub(super) fn answer(
        &mut self,
        path: &str,
        body: &Value,
        nodes: &[(String, String)],
    ) -> Result<Value, String> {
        if path == "init/begin" {
            self.genesis = Some(Aum::from_cbor(&bytes(&body["GenesisAUM"])).map_err(text)?);
            let nodes = nodes.iter().enumerate().map(|(i, (node_key, lock_key))| {
                let lock_key: tailscale::keys::NetworkLockPublicKey = lock_key.parse().unwrap();
                json!({
                    "NodeID": i + 1, "NodePublic": node_key,
                    "RotationPubkey": STANDARD.encode(lock_key.to_bytes()),
                })
            });
            return Ok(json!({"NeedSignatures": nodes.collect::<Vec<_>>()}));
        }
        if path == "init/finish" {
            let genesis = self.genesis.take().ok_or("no init/begin")?;
            let chain = Chain {
                authority: Authority::from_chain(std::slice::from_ref(&genesis)).map_err(text)?,
                store: MemAumStore::from_aums([genesis.clone()]),
                genesis,
            };
            for (i, (node_key, _)) in nodes.iter().enumerate() {
                let signature = bytes(&body["Signatures"][(i + 1).to_string()]);
                chain.authorizes(node_key, &signature)?;
                self.signatures.insert(node_key.clone(), signature);
            }
            self.support = bytes(&body["SupportDisablement"]);
            self.chain = Some(chain);
            return Ok(json!({}));
        }

        let chain = self.chain.as_mut().ok_or("no lock")?;
        let oldest = chain.genesis.hash();
        match path {
            "bootstrap" => Ok(match &self.disabled_with {
                Some(secret) => json!({"DisablementSecret": STANDARD.encode(secret)}),
                None => json!({"GenesisAUM": STANDARD.encode(chain.genesis.serialize())}),
            }),
            "sync/offer" => {
                let ancestors = body["Ancestors"].as_array().unwrap();
                let theirs = SyncOffer {
                    head: hash(&body["Head"])?,
                    ancestors: ancestors.iter().map(hash).collect::<Result<_, _>>()?,
                };
                let ours = chain.authority.sync_offer(&chain.store, oldest);
                let ours = ours.map_err(text)?;
                let missing = chain.authority.missing_aums(&chain.store, &theirs, oldest);
                let missing = missing.map_err(text)?;
                Ok(json!({
                    "Head": ours.head.to_base32(),
                    "Ancestors": ours.ancestors.iter().map(AumHash::to_base32).collect::<Vec<_>>(),
                    "MissingAUMs":
                        missing.iter().map(|aum| STANDARD.encode(aum.serialize())).collect::<Vec<_>>(),
                }))
            }
            "sync/send" => {
                let changes = body["MissingAUMs"].as_array().unwrap().iter();
                let changes: Result<Vec<_>, _> =
                    changes.map(|aum| Aum::from_cbor(&bytes(aum))).collect();
                let changes = changes.map_err(text)?;
                if !changes.is_empty() {
                    let next = chain.authority.inform(&mut chain.store, oldest, &changes);
                    chain.authority = next.map_err(text)?;
                }
                Ok(json!({"Head": chain.authority.head().to_base32()}))
            }
            "sign" => {
                let signature = bytes(&body["Signature"]);
                let node = ts_tka::decode_node_key_signature(&signature).map_err(text)?;
                let node = node.node_public_key().map_err(text)?;
                let node_key = tailscale::keys::NodePublicKey::from(node).to_string();
                chain.authorizes(&node_key, &signature)?;
                self.signatures.insert(node_key, signature);
                Ok(json!({}))
            }
            "disable" => {
                let secret = bytes(&body["DisablementSecret"]);
                if hash(&body["Head"])? != chain.authority.head() {
                    return Err("not the head".into());
                }
                if !chain.authority.valid_disablement(&secret) {
                    return Err("wrong secret".into());
                }
                self.disabled_with = Some(secret);
                Ok(json!({}))
            }
            "affected-sigs" => {
                let key = bytes(&body["KeyID"]);
                let by_key = |signature: &&Vec<u8>| {
                    let signature = ts_tka::decode_node_key_signature(signature).unwrap();
                    signature.unverified_authorizing_key_id() == Ok(&key)
                };
                let signatures = self.signatures.values().filter(by_key);
                let signatures: Vec<_> = signatures.map(|s| STANDARD.encode(s)).collect();
                Ok(json!({"Signatures": signatures}))
            }
            _ => Err(format!("no such request: {path}")),
        }
    }
}

/// A tailnet whose control accepts every node.
struct Net {
    url: String,
    tailnet: watch::Sender<Tailnet>,
    answer: watch::Sender<Answer>,
}

impl Net {
    async fn new() -> Self {
        let answer = watch::Sender::new(Answer::Accept);
        let tailnet = watch::Sender::new(Tailnet::default());
        Self {
            url: control_for(answer.subscribe(), tailnet.clone()).await,
            tailnet,
            answer,
        }
    }

    /// A node that is up.
    async fn node(&self) -> Device {
        let config = tailscale::Config {
            control_server_url: self.url.parse().unwrap(),
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let device = Device::new(&config, None).await.unwrap();
        let up = tokio::time::timeout(Duration::from_secs(40), device.self_node()).await;
        up.expect("up").unwrap();
        device
    }

    /// Two nodes, and a lock that trusts both. Returns their lock keys too.
    async fn locked(&self, secret: &[u8]) -> [(Device, String); 2] {
        let (a, b) = tokio::join!(self.node(), self.node());
        let keys = [report(&a).await.public_key, report(&b).await.public_key];
        ok(
            &a,
            Request::LockInit {
                trusted_keys: keys.iter().map(|key| trusted(key)).collect(),
                disablement_values: vec![encode_hex(&ts_tka::disablement_value(secret))],
                support_disablement: None,
            },
        )
        .await;
        for node in [&a, &b] {
            until(node, "locked and signed", |s| {
                s.enabled && s.node_key_signed
            })
            .await;
        }
        let [key_a, key_b] = keys;
        [(a, key_a), (b, key_b)]
    }
}

fn trusted(key: &str) -> LockTrustedKey {
    LockTrustedKey {
        key: key.to_string(),
        votes: 1,
        ..Default::default()
    }
}

fn add(key: &str) -> Request {
    Request::LockModify {
        add: vec![trusted(key)],
        remove: Vec::new(),
    }
}

fn remove(key: &str) -> Request {
    Request::LockModify {
        add: Vec::new(),
        remove: vec![key.to_string()],
    }
}

fn sign(node: &LockReport) -> Request {
    Request::LockSign {
        node_key: node.node_key.clone(),
        rotation_key: Some(node.public_key.clone()),
    }
}

async fn ok(node: &Device, request: Request) {
    let what = format!("{request:?}");
    match command(node, request).await {
        Response::Ok { .. } => {}
        other => panic!("{what}: {other:?}"),
    }
}

async fn refused(node: &Device, request: Request) -> String {
    let what = format!("{request:?}");
    match command(node, request).await {
        Response::Error { message } => message,
        other => panic!("{what}: {other:?}"),
    }
}

async fn recovery(node: &Device, request: Request) -> String {
    match command(node, request).await {
        Response::LockRecovery { recovery } => recovery,
        other => panic!("{other:?}"),
    }
}

async fn affected(node: &Device, key: &str) -> Vec<String> {
    let key = key.to_string();
    match command(node, Request::LockAffectedSigs { key }).await {
        Response::LockSigs { signatures } => signatures,
        other => panic!("{other:?}"),
    }
}

async fn report(node: &Device) -> LockReport {
    match command(node, Request::LockStatus).await {
        Response::Lock(report) => report,
        other => panic!("{other:?}"),
    }
}

/// The first lock status that `wanted` accepts. A change reaches the nodes with the next network map.
async fn until(node: &Device, what: &str, wanted: impl Fn(&LockReport) -> bool) -> LockReport {
    let mut last = None;
    let seen = async {
        loop {
            let report = report(node).await;
            if wanted(&report) {
                return report;
            }
            last = Some(report);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let seen = tokio::time::timeout(Duration::from_secs(40), seen).await;
    seen.unwrap_or_else(|_| panic!("{what}: {last:?}"))
}

fn keys(report: &LockReport) -> Vec<&str> {
    report.trusted_keys.iter().map(|k| k.key.as_str()).collect()
}

fn trusts<'a>(expected: &'a [&'a str]) -> impl Fn(&LockReport) -> bool + 'a {
    move |report| {
        let (mut now, mut expected) = (keys(report), expected.to_vec());
        now.sort_unstable();
        expected.sort_unstable();
        report.enabled && now == expected
    }
}

const NOT_ACTIVE: &str = "tailnet-lock is not active";

#[tokio::test(flavor = "multi_thread")]
async fn without_a_lock_only_status_log_and_init_work() {
    let net = Net::new().await;
    let node = net.node().await;
    let status = report(&node).await;
    assert!(!status.enabled && !status.node_key_signed && status.trusted_keys.is_empty());
    assert!(status.public_key.starts_with("tlpub:") && status.node_key.starts_with("nodekey:"));
    match command(&node, Request::LockLog { limit: 50 }).await {
        Response::LockLog(log) => assert!(!log.enabled && log.entries.is_empty()),
        other => panic!("{other:?}"),
    }
    let key = status.public_key.clone();
    let modify = format!("tailnet-lock modify failed: modify tailnet-lock keys: {NOT_ACTIVE}");
    for (request, expected) in [
        (add(&key), modify.clone()),
        (remove(&key), modify),
        (sign(&status), format!("signing failed: {NOT_ACTIVE}")),
        (
            Request::LockAffectedSigs { key: key.clone() },
            NOT_ACTIVE.into(),
        ),
        (
            Request::LockSignAuthKey {
                auth_key: "tskey-auth-kXCNTRL-secret".into(),
            },
            format!("wrapping failed: {NOT_ACTIVE}"),
        ),
        (
            Request::LockRecoveryStart {
                remove: vec![key.clone()],
                fork_from: None,
            },
            NOT_ACTIVE.into(),
        ),
        (
            Request::LockLocalDisable,
            format!("tailnet-lock local disable failed: {NOT_ACTIVE}"),
        ),
    ] {
        assert_eq!(refused(&node, request).await, expected);
    }
    // A lock that does not trust this node would lock it out at once.
    let other = format!("tlpub:{}", "22".repeat(32));
    let init = Request::LockInit {
        trusted_keys: vec![trusted(&other)],
        disablement_values: vec!["33".repeat(32)],
        support_disablement: None,
    };
    let message = refused(&node, init).await;
    assert!(message.starts_with("initialization failed: "), "{message}");
    assert!(net.tailnet.borrow().lock.genesis.is_none());
    node.shutdown(Some(Duration::from_secs(5))).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_from_init_to_disable() {
    let net = Net::new().await;
    let (a, b) = tokio::join!(net.node(), net.node());
    let (key_a, key_b) = (report(&a).await.public_key, report(&b).await.public_key);
    let (secret, support) = ([7; 32], [8; 32]);
    let values = [&secret, &support].map(|s| encode_hex(&ts_tka::disablement_value(s)));
    // Go's CLI sends the support secret itself, and control keeps it.
    let init = Request::LockInit {
        trusted_keys: vec![trusted(&key_a), trusted(&key_b)],
        disablement_values: values.to_vec(),
        support_disablement: Some(encode_hex(&support)),
    };
    ok(&a, init).await;
    assert_eq!(net.tailnet.borrow().lock.support, support);
    // Every node that was there stays connected.
    for node in [&a, &b] {
        let status = until(node, "signed", |s| s.enabled && s.node_key_signed).await;
        assert!(trusts(&[&key_a, &key_b])(&status), "{status:?}");
        assert!(status.trusted_keys.iter().all(|k| k.votes == 1));
    }

    // A new node is locked out until a trusted node signs it. It cannot sign itself.
    let c = net.node().await;
    let locked_out = until(&c, "enabled", |s| s.enabled).await;
    assert!(!locked_out.node_key_signed);
    let key_c = locked_out.public_key.clone();
    let message = refused(&c, sign(&locked_out)).await;
    assert_eq!(message, format!("signing failed: {LOCK_NOT_TRUSTED}"));
    let garbage = Request::LockSign {
        node_key: "nodekey:00".into(),
        rotation_key: None,
    };
    assert!(refused(&b, garbage).await.contains("invalid node key"));
    ok(&b, sign(&locked_out)).await;
    until(&c, "signed by b", |s| s.node_key_signed).await;

    // `remove` signs the nodes of the removed key again first, so they stay connected.
    until(&a, "synced", |s| s.enabled).await;
    let signatures = affected(&a, &key_b).await;
    assert_eq!(signatures.len(), 1);
    let signature = super::diag::decode_hex(&signatures[0]).unwrap();
    let signature = ts_tka::decode_node_key_signature(&signature).unwrap();
    let wrapping = signature.unverified_wrapping_public().map(encode_hex);
    assert_eq!(
        wrapping.map(|key| format!("tlpub:{key}")),
        Some(key_c.clone())
    );
    ok(&a, sign(&locked_out)).await;
    assert!(affected(&a, &key_b).await.is_empty());
    ok(&a, remove(&key_b)).await;
    for node in [&a, &b, &c] {
        until(node, "b removed", trusts(&[&key_a])).await;
    }
    until(&c, "still signed", |s| s.node_key_signed).await;
    let message = refused(&b, add(&key_b)).await;
    assert!(
        message.starts_with("tailnet-lock modify failed: "),
        "{message}"
    );

    // `add`, and the log with every change.
    ok(&a, add(&key_c)).await;
    let status = until(&a, "c added", trusts(&[&key_a, &key_c])).await;
    match command(&a, Request::LockLog { limit: 50 }).await {
        Response::LockLog(log) => {
            let changes: Vec<_> = log.entries.iter().map(|e| e.change.as_str()).collect();
            assert_eq!(changes, ["add-key", "remove-key", "checkpoint"]);
            assert_eq!(log.entries[0].hash, status.head);
        }
        other => panic!("{other:?}"),
    }

    // A wrong secret changes nothing.
    let disable = |secret: &[u8]| Request::LockDisable {
        secret_hex: encode_hex(secret),
    };
    let message = refused(&a, disable(&[9; 32])).await;
    assert!(
        message.starts_with("tailnet-lock disable failed: "),
        "{message}"
    );
    assert!(
        !message.contains("0909"),
        "the secret is in the error: {message}"
    );
    assert!(report(&a).await.enabled);
    ok(&a, disable(&secret)).await;
    for node in [&a, &b, &c] {
        until(node, "off", |s| !s.enabled).await;
    }
    for node in [a, b, c] {
        node.shutdown(Some(Duration::from_secs(5))).await;
    }
}

/// `lock revoke-keys`: a stolen key loses what it signed, also changes to the lock.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_takes_back_what_a_stolen_key_changed() {
    let net = Net::new().await;
    let [(a, key_a), (b, key_b)] = net.locked(&[7; 32]).await;
    let c = net.node().await;
    let key_c = until(&c, "enabled", |s| s.enabled).await.public_key;
    ok(&a, add(&key_c)).await;
    until(&c, "c trusted", trusts(&[&key_a, &key_b, &key_c])).await;
    let thief = format!("tlpub:{}", "22".repeat(32));
    ok(&c, add(&thief)).await;
    let all = [key_a.as_str(), &key_b, &key_c, &thief];
    for node in [&a, &b] {
        until(node, "the change of the stolen key", trusts(&all)).await;
    }

    let start = |remove: &[&str], fork_from| Request::LockRecoveryStart {
        remove: remove.iter().map(ToString::to_string).collect(),
        fork_from,
    };
    let bad_fork = refused(&a, start(&[&key_c], Some("junk".into()))).await;
    assert_eq!(bad_fork, "decoding fork-from: not a hash");
    let everything = refused(&a, start(&all, None)).await;
    assert!(!everything.is_empty());

    let one = recovery(&a, start(&[&key_c, &thief], None)).await;
    let cosign = |recovery: &str| Request::LockRecoveryCosign {
        recovery: recovery.to_string(),
    };
    let twice = refused(&a, cosign(&one)).await;
    assert!(twice.contains("already signed"), "{twice}");
    // `tnet` prints and sends the recovery in upper case, as Go prints it.
    let two = recovery(&b, cosign(&one.to_uppercase())).await;
    assert!(two.len() > one.len());
    let finish = Request::LockRecoveryFinish {
        recovery: two.to_uppercase(),
    };
    ok(&b, finish).await;
    for node in [&a, &b, &c] {
        until(node, "recovered", trusts(&[&key_a, &key_b])).await;
    }
    for node in [a, b, c] {
        node.shutdown(Some(Duration::from_secs(5))).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_auth_key_and_a_local_disable() {
    let net = Net::new().await;
    let [(a, key_a), (b, key_b)] = net.locked(&[7; 32]).await;
    let sign = |auth_key: &str| Request::LockSignAuthKey {
        auth_key: auth_key.to_string(),
    };
    let signed = match command(&a, sign("tskey-auth-kXCNTRL-secret")).await {
        Response::LockAuthKey { auth_key } => auth_key,
        other => panic!("{other:?}"),
    };
    assert!(signed.starts_with("tskey-auth-kXCNTRL-secret--TL"));
    let status = until(&a, "a key for the auth key", |s| s.trusted_keys.len() == 3).await;
    let is_new = |k: &&LockTrustedKey| k.key != key_a && k.key != key_b;
    let key = status.trusted_keys.iter().find(is_new).unwrap();
    assert_eq!(key.metadata["purpose"], "pre-auth key");
    assert_eq!(key.metadata["authkey_stableid"], "kXCNTRL");
    let again = refused(&a, sign(&signed)).await;
    assert!(again.contains("already wrapped"), "{again}");

    // `local-disable` counts for this node, and stays when the lock changes.
    ok(&b, Request::LockLocalDisable).await;
    assert!(!report(&b).await.enabled);
    ok(&a, remove(&key.key)).await;
    until(&a, "removed", trusts(&[&key_a, &key_b])).await;
    for _ in 0..20 {
        assert!(!report(&b).await.enabled);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for node in [a, b] {
        node.shutdown(Some(Duration::from_secs(5))).await;
    }
}

/// The first status that `wanted` accepts.
async fn status(
    be: &Mutex<Backend>,
    what: &str,
    wanted: impl Fn(&StatusReport) -> bool,
) -> StatusReport {
    let mut last = None;
    let seen = async {
        loop {
            let status = be.lock().await.status().await;
            if wanted(&status) {
                return status;
            }
            last = Some((status.state, status.auth_url, status.error));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let seen = tokio::time::timeout(Duration::from_secs(40), seen).await;
    seen.unwrap_or_else(|_| panic!("{what}: {last:?}"))
}

/// The login of a node ended while it was down, and the tailnet no longer uses its lock. The node still has
/// the lock and sends no new key. `lock local-disable` works then, and the login goes on with a link.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_disable_lets_an_expired_node_log_in() {
    let net = Net::new().await;
    let dir = std::env::temp_dir().join(format!("tailnetd-lock-expired-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut be = backend_for(&dir);
    be.prefs.control_url = Some(net.url.clone());
    let be = Arc::new(Mutex::new(be));
    let up = async || {
        let up = drive_up(&be, None, None, UpOptions::default()).await;
        up.unwrap();
    };
    let runs = |s: &StatusReport| s.state == "Running" && s.self_ipv4.is_some();
    up().await;
    let address = status(&be, "up", runs).await.self_ipv4;

    let secret = [7; 32];
    let device = async || be.lock().await.device_handle().unwrap();
    let node = device().await;
    let init = Request::LockInit {
        trusted_keys: vec![trusted(&report(&node).await.public_key)],
        disablement_values: vec![encode_hex(&ts_tka::disablement_value(&secret))],
        support_disablement: None,
    };
    ok(&node, init).await;
    until(&node, "locked", |s| s.enabled && s.node_key_signed).await;
    drop(node);
    let chain = profile::profile_netmap_cache_dir(&dir, profile::DEFAULT_PROFILE_ID)
        .join(ts_control::TKA_CHAIN_CACHE_FILE);
    let saved = async {
        while !chain.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let saved = tokio::time::timeout(Duration::from_secs(20), saved).await;
    saved.expect("the lock is on disk");

    // `up --force-reauth` with an auth key that is not signed sends nothing, and the login is not lost.
    let force = UpOptions {
        force_reauth: true,
        ..UpOptions::default()
    };
    let before = net.tailnet.borrow().accepted();
    drive_up(&be, Some("tskey-auth-K".into()), None, force)
        .await
        .unwrap();
    let refused = status(&be, "refused", |s| s.error.is_some()).await;
    assert_eq!(refused.error.as_deref(), Some(KEY_NEEDS_SIGNATURE));
    assert_eq!(net.tailnet.borrow().accepted(), before);
    up().await;
    assert_eq!(status(&be, "up", runs).await.self_ipv4, address);
    assert_eq!(net.tailnet.borrow().accepted(), before);

    be.lock().await.stop_device().await;
    net.tailnet.send_modify(|tailnet| {
        tailnet.expire();
        tailnet.lock.disabled_with = Some(secret.to_vec());
    });
    net.answer.send_replace(Answer::LoginUrl(1));
    up().await;
    let refused = status(&be, "refused", |s| s.error.is_some()).await;
    assert_eq!(
        (refused.state.as_str(), refused.auth_url, refused.error),
        ("NeedsLogin", None, Some(KEY_NEEDS_SIGNATURE.to_owned()))
    );

    ok(&*device().await, Request::LockLocalDisable).await;
    let url = login_url(1);
    let asks = |s: &StatusReport| s.auth_url.as_ref() == Some(&url);
    let asked = status(&be, "a login link", asks).await;
    assert_eq!((asked.state.as_str(), asked.error), ("NeedsLogin", None));
    net.answer.send_replace(Answer::Accept);
    assert_eq!(status(&be, "up again", runs).await.self_ipv4, address);
    be.lock().await.stop_device().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A node with a login on `net` and its lock on disk. The node is down.
struct LockedNode {
    be: Arc<Mutex<Backend>>,
    dir: std::path::PathBuf,
    /// The netmap cache with the lock.
    cache: std::path::PathBuf,
}

fn runs(status: &StatusReport) -> bool {
    status.state == "Running" && status.self_ipv4.is_some()
}

impl LockedNode {
    async fn on(net: &Net, name: &str) -> Self {
        let name = format!("tailnetd-lock-{name}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut be = backend_for(&dir);
        be.prefs.control_url = Some(net.url.clone());
        let locked = Self {
            be: Arc::new(Mutex::new(be)),
            cache: profile::profile_netmap_cache_dir(&dir, profile::DEFAULT_PROFILE_ID),
            dir,
        };
        let node = locked.up(UpOptions::default()).await;
        let key = report(&node).await.public_key;
        ok(&node, init(&key)).await;
        until(&node, "locked", |s| s.enabled && s.node_key_signed).await;
        drop(node);
        let chain = locked.cache.join(ts_control::TKA_CHAIN_CACHE_FILE);
        let saved = async {
            while !chain.is_file() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let saved = tokio::time::timeout(Duration::from_secs(20), saved).await;
        saved.expect("the lock is on disk");
        locked.be.lock().await.stop_device().await;
        locked
    }

    async fn up(&self, opts: UpOptions) -> Arc<Device> {
        drive_up(&self.be, None, None, opts).await.unwrap();
        self.running().await
    }

    async fn running(&self) -> Arc<Device> {
        status(&self.be, "up", runs).await;
        let mut be = self.be.lock().await;
        be.record_enrolment().await.unwrap();
        be.device_handle().unwrap()
    }

    /// A new daemon with the files of this one.
    async fn restart(&mut self) {
        self.be.lock().await.stop_device().await;
        let be = Backend::load(&self.dir).await.unwrap();
        self.be = Arc::new(Mutex::new(be));
    }

    async fn sees_a_peer(&self, what: &str) {
        status(&self.be, what, |s| !s.peers.is_empty()).await;
    }

    async fn end(self) {
        self.be.lock().await.stop_device().await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn init(key: &str) -> Request {
    Request::LockInit {
        trusted_keys: vec![trusted(key)],
        disablement_values: vec![encode_hex(&ts_tka::disablement_value(&[7; 32]))],
        support_disablement: None,
    }
}

/// The key of a login is gone, and the next login is on a tailnet without a lock. The lock of the old login
/// does not lock the node out there.
#[tokio::test(flavor = "multi_thread")]
async fn the_lock_ends_with_a_login_whose_key_is_gone() {
    for restart in [false, true] {
        let net = Net::new().await;
        let mut node = LockedNode::on(&net, "gone").await;
        std::fs::remove_file(node.dir.join("node.key.json")).unwrap();
        net.tailnet.send_replace(Tailnet::default());
        let peer = net.node().await;
        if restart {
            node.restart().await;
        }
        let device = node.up(UpOptions::default()).await;
        assert!(!report(&device).await.enabled, "restart: {restart}");
        node.sees_a_peer("no lock").await;
        drop(device);
        node.end().await;
        peer.shutdown(Some(Duration::from_secs(5))).await;
    }
}

/// The lock of a control server does not go with the node to another one, whoever names the new server.
#[tokio::test(flavor = "multi_thread")]
async fn the_lock_stays_with_its_control_server() {
    for way in ["up", "config file", "policy"] {
        let (net, other) = (Net::new().await, Net::new().await);
        let node = LockedNode::on(&net, "server").await;
        let peer = other.node().await;
        let device = match way {
            "up" => {
                let opts = UpOptions {
                    control_url: Some(other.url.clone()),
                    ..UpOptions::default()
                };
                node.up(opts).await
            }
            "policy" => {
                let policy = json!({ "LoginURL": other.url }).to_string();
                let policy = super::syspolicy::resolve_json_for_test(&policy).unwrap();
                node.be.lock().await.test_sys_policy = Some(policy);
                node.up(UpOptions::default()).await
            }
            _ => {
                let file = json!({ "version": "alpha0", "ServerURL": other.url, "Locked": false });
                let mut be = node.be.lock().await;
                super::tests::use_config(&mut be, &node.dir, &file.to_string());
                be.prefs.want_running = true;
                drop(be);
                super::drive_reload_config(&node.be).await.unwrap();
                node.running().await
            }
        };
        assert!(!report(&device).await.enabled, "{way}");
        node.sees_a_peer(way).await;
        drop(device);
        node.end().await;
        peer.shutdown(Some(Duration::from_secs(5))).await;
    }
}

/// The new tailnet has a lock of its own. The node takes that one, and keeps it from then on.
#[tokio::test(flavor = "multi_thread")]
async fn the_lock_of_the_new_control_server_stays() {
    let (net, other) = (Net::new().await, Net::new().await);
    let mut node = LockedNode::on(&net, "new-lock").await;
    let peer = other.node().await;
    let peer_key = report(&peer).await.public_key;
    ok(&peer, init(&peer_key)).await;
    until(&peer, "locked", |s| s.enabled).await;
    let opts = UpOptions {
        control_url: Some(other.url.clone()),
        ..UpOptions::default()
    };
    let device = node.up(opts).await;
    let locked = until(&device, "the new lock", trusts(&[&peer_key])).await;
    ok(&peer, sign(&locked)).await;
    until(&device, "signed", |s| s.node_key_signed).await;
    node.sees_a_peer("signed").await;
    drop(device);

    let kept = node.cache.join("kept");
    std::fs::write(&kept, "").unwrap();
    for step in ["set", "down and up", "restart"] {
        let device = match step {
            "set" => {
                let set = super::SetOptions {
                    shields_up: Some(true),
                    ..Default::default()
                };
                super::drive_set(&node.be, set).await.unwrap();
                node.running().await
            }
            _ => {
                match step {
                    "restart" => node.restart().await,
                    _ => {
                        let mut be = node.be.lock().await;
                        be.down(super::alwayson::Actor::Daemon).await.unwrap();
                    }
                }
                node.up(UpOptions::default()).await
            }
        };
        assert!(kept.exists(), "{step}");
        until(&device, step, trusts(&[&peer_key])).await;
        node.sees_a_peer(step).await;
    }
    node.end().await;
    peer.shutdown(Some(Duration::from_secs(5))).await;
}

/// On the same control server, only that server can say that the tailnet is another one. So the lock stays,
/// and the status names the ways out.
#[tokio::test(flavor = "multi_thread")]
async fn a_control_server_cannot_end_the_lock_with_another_tailnet() {
    for way_out in ["local-disable", "logout"] {
        let net = Net::new().await;
        let node = LockedNode::on(&net, "same-server").await;
        net.tailnet.send_replace(Tailnet::default());
        let peer = net.node().await;
        let device = node.up(UpOptions::default()).await;
        let warned = |s: &StatusReport| s.health.iter().any(|text| text == super::WARN_OLD_LOCK);
        let out = status(&node.be, "locked out", warned).await;
        assert!(out.peers.is_empty() && report(&device).await.enabled);
        if way_out == "logout" {
            drop(device);
            let mut be = node.be.lock().await;
            be.logout(super::alwayson::Actor::Daemon).await.unwrap();
            drop(be);
            node.up(UpOptions::default()).await;
        } else {
            ok(&device, Request::LockLocalDisable).await;
        }
        node.sees_a_peer(way_out).await;
        status(&node.be, "no warning", |s| !warned(s)).await;
        node.end().await;
        peer.shutdown(Some(Duration::from_secs(5))).await;
    }
}
