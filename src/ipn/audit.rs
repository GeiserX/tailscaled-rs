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
    DeviceState, FileAuditLogStore,
};
use tokio::time::Instant;

/// What the last try to send leaves of the time that a stop of the engine may take.
const FOR_THE_ENGINE: Duration = Duration::from_secs(2);

/// The login that a record is about, read when the record is written. A part is `None` if it was not known then.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Login {
    /// The control server. The ids of two servers can be the same.
    server: Option<String>,
    /// The stable id of the node. Another account gets another one, and the same user keeps it with a new key.
    node: Option<String>,
    /// The public node key. It counts only if `node` was not known.
    key: Option<String>,
}

impl Login {
    /// The login of a device on `server`.
    async fn of(device: &Device, server: Option<String>) -> Self {
        let key = device.watch_key_state().borrow().node_key.public_key();
        let node = tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, device.self_node()).await;
        // Between a new login and its first network map, the engine still has the node of the old one.
        let node = node.ok().and_then(Result::ok);
        let node = node.filter(|node| node.node_key == key);
        Self {
            server,
            node: node.map(|node| node.stable_id.0),
            key: Some(key.to_string()),
        }
    }

    /// The login of a node that has no device.
    pub(super) fn of_key(
        server: Option<String>,
        key: Option<tailscale::keys::NodePublicKey>,
    ) -> Self {
        Self {
            server,
            node: None,
            key: key.map(|key| key.to_string()),
        }
    }

    /// Whether a record of this login is for the admin of the login `now`.
    fn is(&self, now: &Self) -> bool {
        let same_node = match &self.node {
            Some(_) => self.node == now.node,
            None => self.key.is_some() && self.key == now.key,
        };
        self.server.is_some() && self.server == now.server && same_node
    }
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
    /// One for all loggers: each write replaces the whole file.
    store: Option<Arc<Store>>,
    logger: Option<AuditLogger>,
}

impl Audit {
    fn store(&mut self, state_dir: &Path) -> Result<Arc<Store>> {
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
            .context("disconnect not allowed: cannot save the reason for the admin")
    }

    /// Before the engine stops, which must be over at `deadline`: try once more to send what is left. If the
    /// node is not connected, that waits for the next start.
    pub(super) async fn stop(&mut self, device: &Device, deadline: Instant) {
        if let Some(logger) = self.logger.take() {
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = if is_connected(device).await {
                left.saturating_sub(FOR_THE_ENGINE)
            } else {
                Duration::ZERO
            };
            logger.flush_and_stop(wait).await;
        }
    }

    /// Delete the unsent records of `profile`, whose login is over. If that fails they stay on disk, but no
    /// other login sends them.
    pub(super) fn forget(&mut self, state_dir: &Path, profile: &str) {
        let forget = |store: Arc<Store>| {
            let count = store.load(profile)?.len();
            if count > 0 {
                store.save(profile, &[])?;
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

/// Whether control takes a record now. Before that, it can refuse one for good.
async fn is_connected(device: &Device) -> bool {
    match device.device_state() {
        DeviceState::Running => true,
        // `up --force-reauth` on a node that is up: the old login works until the new one is done.
        DeviceState::NeedsLogin(_) => super::works_while_logging_in(device).await,
        _ => false,
    }
}

/// Sends through the engine, as soon as the node is connected with the login of the record.
struct Control {
    device: std::sync::Weak<Device>,
    server: Option<String>,
}

impl AuditLogTransport for Control {
    fn send_audit_log(
        &self,
        entry: AuditLogEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
        Box::pin(async move {
            let device = || self.device.upgrade().ok_or(AuditLogError::NoNodeKey);
            let mut states = device()?.watch_state();
            while !is_connected(&*device()?).await {
                let changed = states.changed().await;
                changed.map_err(|_| AuditLogError::NoNodeKey)?;
            }
            let device = device()?;
            let now = Login::of(&device, self.server.clone()).await;
            if now.node.is_none() {
                return Err(AuditLogError::NoNodeKey);
            }
            let saved = serde_json::from_str::<Saved>(&entry.details).ok();
            let Some(saved) = saved.filter(|saved| saved.login.is(&now)) else {
                tracing::warn!("an audit record of another login was not sent: it is deleted");
                return Ok(());
            };
            let time = entry.timestamp.into();
            device
                .send_audit_log(entry.action, saved.details, Some(time))
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Login;

    #[test]
    fn a_record_is_only_for_the_login_that_it_names() {
        let login = |server: &str, node: &str, key: &str| {
            let known = |part: &str| (!part.is_empty()).then(|| part.to_owned());
            Login {
                server: known(server),
                node: known(node),
                key: known(key),
            }
        };
        let now = login("a", "n1", "k1");
        for (record, sent) in [
            (login("a", "n1", "k1"), true),
            // The same user logged in again after the key expired.
            (login("a", "n1", "k0"), true),
            // An admin removed the node, and it came back with the key it had.
            (login("a", "n0", "k1"), false),
            // Another server, whose ids are the same.
            (login("b", "n1", "k1"), false),
            (login("", "n1", "k1"), false),
            // The node was not known when the record was made: only the same key is the same login.
            (login("a", "", "k1"), true),
            (login("a", "", "k0"), false),
            (login("a", "", ""), false),
        ] {
            let what = serde_json::to_string(&record).unwrap();
            assert_eq!(record.is(&now), sent, "{what}");
        }
    }
}
