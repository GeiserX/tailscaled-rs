//! The records that tell the admin of the tailnet why a user disconnected this node.
//!
//! A disconnect that the always-on policy allows only with a reason ([`super::alwayson`]) leaves a record.
//! It is first written to disk, and a disconnect whose record cannot be written is refused. The engine's
//! [`AuditLogger`] then sends it to the control server, tries again for some minutes, and deletes it. What is
//! not sent when the engine stops goes out at the next start (Go `ipn/auditlog`).
//!
//! A record is only for the admin of the tailnet that the node was in. The next login of the profile can be in
//! another one, also without a logout. So each record names its [`Login`], and one of another login is deleted
//! in place of sent.
//!
//! The text was typed by a user for the admin, so it is never written to our own log.

use std::{future::Future, io, path::Path, pin::Pin, sync::Arc, time::Duration};

use anyhow::{Context as _, Result};
use tailscale::{
    AuditLogEntry, AuditLogError, AuditLogStore, AuditLogTransport, AuditLogger, AuditLoggerOpts,
    AuditStorageError, AuditTransaction, ClientAuditAction, DEFAULT_AUDIT_LOG_FILENAME, Device,
    DeviceState, FileAuditLogStore, NodeInfo, delete_audit_records, keys::NodePublicKey,
};
use tokio::time::Instant;

/// Why a disconnect is refused without a record.
pub(super) const NOT_SAVED: &str = "disconnect not allowed: cannot save the reason for the admin";

/// What the last try to send leaves of the time that a stop of the engine may take.
const FOR_THE_ENGINE: Duration = Duration::from_secs(2);

/// The time between two looks at a node that cannot send yet. Most changes that matter also change its state.
const LOOK_AGAIN: Duration = Duration::from_secs(2);

/// The login that a record is about, read when the record is written. A part is `None` if it was not known then.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Login {
    /// The control server. The ids of two servers can be the same.
    server: Option<String>,
    /// The stable id of the tailnet. Not every server has one.
    tailnet: Option<String>,
    /// The stable id of the node. Another account gets another one, and the same user keeps it with a new key.
    node: Option<String>,
    /// The public node key. It counts only if `node` is not known.
    key: Option<String>,
}

impl Login {
    /// The login of a device on `server`.
    async fn of(device: &Device, server: Option<String>) -> Self {
        let (key, node) = key_and_node(device).await;
        Self::new(server, key, node.as_ref())
    }

    /// The login of a node that has no device.
    pub(super) fn of_key(server: Option<String>, key: Option<NodePublicKey>) -> Self {
        Self {
            server,
            key: key.map(|key| key.to_string()),
            ..Self::default()
        }
    }

    fn new(server: Option<String>, key: NodePublicKey, node: Option<&NodeInfo>) -> Self {
        let known = |id: &str| (!id.is_empty()).then(|| id.to_owned());
        Self {
            tailnet: node
                .and_then(|node| node.stable_tailnet_id.as_ref())
                .and_then(|id| known(&id.0)),
            node: node.and_then(|node| known(&node.stable_id.0)),
            ..Self::of_key(server, Some(key))
        }
    }

    /// Whether a record of this login is for the admin of the login `now`.
    ///
    /// The id of a node says who it is only inside its tailnet. If just one side names the tailnet, the key must be
    /// the same too. If the node was not known when the record was made, the key is all there is: the record then
    /// also goes to another tailnet that the same user has joined with that key since.
    fn is(&self, now: &Self) -> bool {
        let server = now.server.as_ref().and_then(|now| now.parse().ok());
        let same_server =
            server.is_some_and(|server| super::names_login_server(self.server.as_deref(), &server));
        // `None`: one side does not know it.
        let same = |id: &Option<String>, now: &Option<String>| Some(id.as_ref()? == now.as_ref()?);
        let same_tailnet = same(&self.tailnet, &now.tailnet);
        let same_node = same(&self.node, &now.node);
        let same_key = same(&self.key, &now.key) == Some(true);
        let node_is_enough = self.tailnet.is_some() == now.tailnet.is_some();
        same_server
            && same_tailnet != Some(false)
            && same_node != Some(false)
            && (same_key || same_node == Some(true) && node_is_enough)
    }
}

/// The node key that `device` has now, and its node if control has sent one for that key. Between a new login
/// and its first network map, the engine still has the node of the old one.
async fn key_and_node(device: &Device) -> (NodePublicKey, Option<NodeInfo>) {
    let key = device.watch_key_state().borrow().node_key.public_key();
    let node = tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, device.self_node()).await;
    let node = node.ok().and_then(Result::ok);
    (key, node.filter(|node| node.node_key == key))
}

/// The login with which control takes a record now, and its node key. `None` while there is none: control can
/// refuse a record for good then.
async fn live_login(device: &Device, server: Option<String>) -> Option<(NodePublicKey, Login)> {
    let live = match device.device_state() {
        DeviceState::Running => true,
        // After `up --force-reauth` on a node that is up, the old login works until the new one is done. The engine
        // knows if its key expired or an admin removed the node. Its `self_node` stays the old one then.
        DeviceState::NeedsLogin(_) => super::works_while_logging_in(device).await,
        _ => false,
    };
    if !live {
        return None;
    }
    let (key, node) = key_and_node(device).await;
    let node = node?;
    Some((key, Login::new(server, key, Some(&node))))
}

/// What is saved as the details of a record.
#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    login: Login,
    details: String,
}

/// The engine's file, without the text of a parse error: that can have a piece of a record in it.
struct Store(FileAuditLogStore);

fn without_contents(e: AuditStorageError) -> AuditStorageError {
    match e {
        AuditStorageError::Corrupt { .. } | AuditStorageError::Json(_) => {
            let text = format!("the file {DEFAULT_AUDIT_LOG_FILENAME} is damaged");
            AuditStorageError::Io(io::Error::new(io::ErrorKind::InvalidData, text))
        }
        e => e,
    }
}

impl AuditLogStore for Store {
    fn load(&self, profile: &str) -> Result<Vec<AuditTransaction>, AuditStorageError> {
        self.0.load(profile).map_err(without_contents)
    }

    fn save(&self, profile: &str, records: &[AuditTransaction]) -> Result<(), AuditStorageError> {
        self.0.save(profile, records).map_err(without_contents)
    }
}

/// The records of all profiles, and the logger of the profile that is up.
#[derive(Default)]
pub(super) struct Audit {
    /// One for all loggers: each write replaces the whole file, and the engine has a lock for each store.
    store: Option<Arc<dyn AuditLogStore>>,
    logger: Option<AuditLogger>,
}

impl Audit {
    fn store(&mut self, state_dir: &Path) -> Result<Arc<dyn AuditLogStore>> {
        if let Some(store) = &self.store {
            return Ok(store.clone());
        }
        let store = FileAuditLogStore::in_state_dir(state_dir).map_err(without_contents)?;
        Ok(self.store.insert(Arc::new(Store(store))).clone())
    }

    fn logger(&mut self, state_dir: &Path, profile: &str) -> Result<AuditLogger> {
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(self.store(state_dir)?));
        logger.set_profile_id(profile)?;
        Ok(logger)
    }

    /// Send the records of `profile` with `device`, which is on `server`, those of earlier runs too.
    pub(super) fn start(
        &mut self,
        state_dir: &Path,
        profile: &str,
        device: &Arc<Device>,
        server: Option<String>,
    ) {
        let started = self.logger(state_dir, profile).and_then(|logger| {
            let device = Arc::downgrade(device);
            logger.start(Arc::new(Control { device, server }))?;
            Ok(logger)
        });
        match started {
            Ok(logger) => self.logger = Some(logger),
            // The next disconnect with a reason tries again.
            Err(e) => tracing::warn!("cannot send audit records to the control server: {e:#}"),
        }
    }

    /// Save a record that `profile` is being disconnected from the login of `device`, which is on `server`. It
    /// is sent in the background.
    pub(super) async fn disconnect_device(
        &mut self,
        state_dir: &Path,
        profile: &str,
        (device, server): (&Arc<Device>, Option<String>),
        details: String,
    ) -> Result<()> {
        if self.logger.is_none() {
            self.start(state_dir, profile, device, server.clone());
        }
        let login = Login::of(device, server).await;
        self.disconnect(state_dir, profile, login, details)
    }

    /// Save a record that `profile` is being disconnected from `login`.
    pub(super) fn disconnect(
        &mut self,
        state_dir: &Path,
        profile: &str,
        login: Login,
        details: String,
    ) -> Result<()> {
        let details = serde_json::to_string(&Saved { login, details })?;
        let logger = match &self.logger {
            Some(logger) => Ok(logger.clone()),
            None => self.logger(state_dir, profile),
        };
        logger
            .and_then(|logger| Ok(logger.enqueue(ClientAuditAction::node_disconnect(), details)?))
            .context(NOT_SAVED)
    }

    /// Before the engine stops, which must be over at `deadline`: try once more to send what is left. If the
    /// node is not connected, that waits for the next start.
    pub(super) async fn stop(&mut self, device: &Device, deadline: Instant) {
        if let Some(logger) = self.logger.take() {
            let end = deadline - FOR_THE_ENGINE;
            let login = tokio::time::timeout_at(end, live_login(device, None)).await;
            let wait = if matches!(login, Ok(Some(_))) {
                end.saturating_duration_since(Instant::now())
            } else {
                Duration::ZERO
            };
            logger.flush_and_stop(wait).await;
        }
    }

    /// Delete the unsent records of `profile`, whose login is over. If that fails they stay on disk, but no
    /// other login sends them.
    pub(super) fn forget(&mut self, state_dir: &Path, profile: &str) {
        let forget = |store: Arc<dyn AuditLogStore>| {
            let count = store.load(profile)?.len();
            if count > 0 {
                delete_audit_records(&store, profile)?;
            }
            Ok(count)
        };
        match self.store(state_dir).and_then(forget) {
            Ok(0) => {}
            Ok(count) => tracing::warn!(
                count,
                "the login ended before its audit records were sent: they are deleted"
            ),
            Err(e) => tracing::warn!("cannot delete the unsent audit records: {e:#}"),
        }
    }
}

/// Sends through the engine, as soon as the node is connected with the login of the record.
struct Control {
    device: std::sync::Weak<Device>,
    server: Option<String>,
}

impl Control {
    /// Wait until the node is connected. The engine counts each error as a try and deletes the record after some,
    /// so this does not end with one.
    async fn connected(&self) -> (Arc<Device>, NodePublicKey, Login) {
        loop {
            let Some(device) = self.device.upgrade() else {
                return std::future::pending().await;
            };
            let mut states = device.watch_state();
            if let Some((key, login)) = live_login(&device, self.server.clone()).await {
                return (device, key, login);
            }
            drop(device);
            // A new network map does not always change the state.
            let _ = tokio::time::timeout(LOOK_AGAIN, states.changed()).await;
        }
    }
}

impl AuditLogTransport for Control {
    fn send_audit_log(
        &self,
        entry: AuditLogEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
        Box::pin(async move {
            let saved = serde_json::from_str::<Saved>(&entry.details).ok();
            loop {
                let (device, key, now) = self.connected().await;
                let Some(saved) = saved.as_ref().filter(|saved| saved.login.is(&now)) else {
                    tracing::warn!("an audit record of another login was not sent: it is deleted");
                    return Ok(());
                };
                #[cfg(test)]
                super::logout_tests::before_send().await;
                let (action, time) = (entry.action.clone(), entry.timestamp.into());
                let details = saved.details.clone();
                let sent = device.send_audit_log_as(key, action, details, Some(time));
                match sent.await {
                    // A new login came in between, and nothing was sent. Look at that one.
                    Err(AuditLogError::NoNodeKey) => {}
                    result => return result,
                }
                drop(device);
                tokio::time::sleep(LOOK_AGAIN).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Login;

    #[test]
    fn a_record_is_only_for_the_login_that_it_names() {
        let login = |server: &str, [tailnet, node, key]: [&str; 3]| {
            let known = |part: &str| (!part.is_empty()).then(|| part.to_owned());
            Login {
                server: known(server),
                tailnet: known(tailnet),
                node: known(node),
                key: known(key),
            }
        };
        let (a, tailscale) = ("https://a.example/", "https://login.tailscale.com/");
        // (the record, the login now, whether it is the same)
        for (record, now, same) in [
            ((a, ["", "n1", "k1"]), (a, ["", "n1", "k1"]), true),
            // The same user logged in again after the key expired.
            ((a, ["", "n1", "k0"]), (a, ["", "n1", "k1"]), true),
            // An admin removed the node, and it came back with the key it had.
            ((a, ["", "n0", "k1"]), (a, ["", "n1", "k1"]), false),
            // The ids of two tailnets can be the same. Not every server names its tailnets.
            ((a, ["t0", "n1", "k1"]), (a, ["t1", "n1", "k1"]), false),
            ((a, ["t1", "n1", "k0"]), (a, ["t1", "n1", "k1"]), true),
            // Only one side names its tailnet, so the id of the node is not enough.
            ((a, ["", "n1", "k0"]), (a, ["t1", "n1", "k1"]), false),
            ((a, ["t1", "n1", "k0"]), (a, ["", "n1", "k1"]), false),
            ((a, ["", "n1", "k1"]), (a, ["t1", "n1", "k1"]), true),
            ((a, ["t1", "n1", "k1"]), (a, ["", "n1", "k1"]), true),
            ((a, ["", "n0", "k1"]), (a, ["t1", "n1", "k1"]), false),
            ((a, ["t0", "", "k1"]), (a, ["t1", "n1", "k1"]), false),
            // Another server, whose ids are the same.
            (
                ("https://b.example/", ["", "n1", "k1"]),
                (a, ["", "n1", "k1"]),
                false,
            ),
            (("", ["", "n1", "k1"]), (a, ["", "n1", "k1"]), false),
            (("", ["", "n1", "k1"]), ("", ["", "n1", "k1"]), false),
            // The same server under another name.
            (
                ("https://a.example", ["", "n1", "k1"]),
                (a, ["", "n1", "k1"]),
                true,
            ),
            (
                ("https://controlplane.tailscale.com", ["", "n1", "k1"]),
                (tailscale, ["", "n1", "k1"]),
                true,
            ),
            // The node was not known when the record was made, or its server gives it no id.
            ((a, ["", "", "k1"]), (a, ["", "n1", "k1"]), true),
            ((a, ["", "", "k0"]), (a, ["", "n1", "k1"]), false),
            ((a, ["", "", ""]), (a, ["", "n1", "k1"]), false),
            ((a, ["", "", "k1"]), (a, ["", "", "k1"]), true),
            ((a, ["", "", "k0"]), (a, ["", "", "k1"]), false),
        ] {
            let what = format!("{record:?}, now {now:?}");
            let (record, now) = (login(record.0, record.1), login(now.0, now.1));
            assert_eq!(record.is(&now), same, "{what}");
        }
    }
}
