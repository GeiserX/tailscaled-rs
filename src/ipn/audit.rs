//! The records that tell the admin of the tailnet why a user disconnected this node.
//!
//! A disconnect that the always-on policy allows only with a reason ([`super::alwayson`]) leaves a record.
//! It is first written to disk, and a disconnect whose record cannot be written is refused. The engine's
//! [`AuditLogger`] then sends it to the control server, tries again for some minutes, and deletes it. What is
//! not sent when the engine stops goes out at the next start of the same login (Go `ipn/auditlog`).
//!
//! The text was typed by a user for the admin, so it is never written to our own log.

use std::{future::Future, path::Path, pin::Pin, sync::Arc, time::Duration};

use anyhow::{Context as _, Result};
use tailscale::{
    AuditLogEntry, AuditLogError, AuditLogStore, AuditLogTransport, AuditLogger, AuditLoggerOpts,
    ClientAuditAction, Device, DeviceState, FileAuditLogStore,
};

/// How long the last try to send may hold up a stop of the engine (Go `ipn/auditlog/extension.go:135-140`).
const LAST_TRY: Duration = Duration::from_secs(5);

/// The records of all profiles, and the logger of the profile that is up.
#[derive(Default)]
pub(super) struct Audit {
    /// One for all loggers: each write replaces the whole file.
    store: Option<Arc<FileAuditLogStore>>,
    logger: Option<AuditLogger>,
}

impl Audit {
    fn store(&mut self, state_dir: &Path) -> Result<Arc<FileAuditLogStore>> {
        if let Some(store) = &self.store {
            return Ok(store.clone());
        }
        let store = Arc::new(FileAuditLogStore::in_state_dir(state_dir)?);
        Ok(self.store.insert(store).clone())
    }

    fn logger(&mut self, state_dir: &Path, profile: &str) -> Result<AuditLogger> {
        let logger = AuditLogger::new(AuditLoggerOpts::with_store(self.store(state_dir)?));
        logger.set_profile_id(profile)?;
        Ok(logger)
    }

    /// Send the records of `profile` with `device`, those of earlier runs too.
    pub(super) fn start(&mut self, state_dir: &Path, profile: &str, device: &Arc<Device>) {
        let started = self.logger(state_dir, profile).and_then(|logger| {
            logger.start(Arc::new(Control(Arc::downgrade(device))))?;
            Ok(logger)
        });
        match started {
            Ok(logger) => self.logger = Some(logger),
            // The next record fails in the same way, and then the user hears of it.
            Err(e) => tracing::warn!("cannot send audit records to the control server: {e:#}"),
        }
    }

    /// Save a record that `profile` is being disconnected. It is sent in the background.
    pub(super) fn disconnect(
        &mut self,
        state_dir: &Path,
        profile: &str,
        details: String,
    ) -> Result<()> {
        let logger = match &self.logger {
            Some(logger) => Ok(logger.clone()),
            None => self.logger(state_dir, profile),
        };
        logger
            .and_then(|logger| Ok(logger.enqueue(ClientAuditAction::node_disconnect(), details)?))
            .context("disconnect not allowed: cannot save the reason for the admin")
    }

    /// Before the engine stops: try once more to send what is left. If the node is not connected, that
    /// waits for the next start.
    pub(super) async fn stop(&mut self, device: &Device) {
        if let Some(logger) = self.logger.take() {
            let connected = *device.watch_state().borrow() == DeviceState::Running;
            let wait = if connected { LAST_TRY } else { Duration::ZERO };
            logger.flush_and_stop(wait).await;
        }
    }

    /// Delete the unsent records of `profile`, whose login is over. The next login can be in another
    /// tailnet, whose admin must not get them.
    pub(super) fn forget(&mut self, state_dir: &Path, profile: &str) -> Result<()> {
        let store = self.store(state_dir);
        let unsent = match store.and_then(|store| Ok((store.load(profile)?.len(), store))) {
            Ok((0, _)) => return Ok(()),
            Ok(unsent) => unsent,
            // Nobody can read them, so nobody sends them either.
            Err(e) => {
                tracing::warn!("cannot read the unsent audit records: {e:#}");
                return Ok(());
            }
        };
        let (count, store) = unsent;
        store
            .save(profile, &[])
            .context("deleting the unsent audit records")?;
        tracing::warn!(
            count,
            "the login ended before its audit records were sent: they are deleted"
        );
        Ok(())
    }
}

/// Sends through the engine, as soon as the node is connected.
struct Control(std::sync::Weak<Device>);

impl AuditLogTransport for Control {
    fn send_audit_log(
        &self,
        entry: AuditLogEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditLogError>> + Send + '_>> {
        Box::pin(async move {
            let state = self.0.upgrade().map(|device| device.watch_state());
            let mut state = state.ok_or(AuditLogError::NoNodeKey)?;
            // Before that, control can refuse the record for good.
            let up = state.wait_for(|state| *state == DeviceState::Running).await;
            up.map(drop).map_err(|_| AuditLogError::NoNodeKey)?;
            let device = self.0.upgrade().ok_or(AuditLogError::NoNodeKey)?;
            let time = entry.timestamp.into();
            device
                .send_audit_log(entry.action, entry.details, Some(time))
                .await
        })
    }
}
