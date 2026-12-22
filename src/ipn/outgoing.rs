//! The Taildrop files this node is sending or has sent, for the watch feed (Go
//! `Notify.OutgoingFiles`, `feature/taildrop/ext.go:425-449`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::watch;

use crate::localapi::OutgoingFileView;

/// Finished transfers kept in the list. Go keeps every one until the profile changes, and sends the
/// whole list on each change.
const MAX_FINISHED: usize = 128;

/// The list, oldest transfer first. Clones share it. Each change wakes every subscriber.
#[derive(Clone)]
pub struct OutgoingFiles {
    list: Arc<watch::Sender<Vec<OutgoingFileView>>>,
    /// How often the list was emptied. Changes only under the list's lock.
    epoch: Arc<AtomicU64>,
    /// The `epoch` this handle was taken in ([`current`](Self::current)).
    taken_in: u64,
}

impl Default for OutgoingFiles {
    fn default() -> Self {
        Self {
            list: Arc::new(watch::Sender::new(Vec::new())),
            epoch: Arc::default(),
            taken_in: 0,
        }
    }
}

impl OutgoingFiles {
    /// The list and its changes. The current list counts as seen.
    pub fn subscribe(&self) -> watch::Receiver<Vec<OutgoingFileView>> {
        self.list.subscribe()
    }

    /// A handle for a send that begins now. Once [`forget`](Self::forget) empties the list, the
    /// handle adds nothing to it: a send may prepare for a while, and by then the list can belong to
    /// another profile.
    pub(super) fn current(&self) -> Self {
        Self {
            taken_in: self.epoch.load(Ordering::Relaxed),
            ..self.clone()
        }
    }

    /// Add a transfer that starts now.
    pub(crate) fn start(
        &self,
        peer_id: &str,
        name: &str,
        size: u64,
    ) -> std::io::Result<OutgoingTransfer> {
        let mut id = [0u8; 15];
        getrandom::fill(&mut id).map_err(|e| std::io::Error::other(e.to_string()))?;
        // Go's `rands.HexString(30)`.
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let file = OutgoingFileView {
            id: id.clone(),
            peer_id: peer_id.to_string(),
            name: name.to_string(),
            started: now_rfc3339(),
            declared_size: i64::try_from(size).unwrap_or(i64::MAX),
            sent: 0,
            finished: false,
            succeeded: false,
        };
        self.list.send_if_modified(|files| {
            if self.epoch.load(Ordering::Relaxed) != self.taken_in {
                return false;
            }
            let finished = files.iter().filter(|f| f.finished).count();
            let mut excess = finished.saturating_sub(MAX_FINISHED);
            files.retain(|f| {
                let drop = f.finished && excess > 0;
                excess -= usize::from(drop);
                !drop
            });
            files.push(file);
            true
        });
        Ok(OutgoingTransfer {
            files: self.clone(),
            id,
            pulled: Arc::default(),
            ended: false,
        })
    }

    /// Empty the list without a push, as Go drops it when the profile's user goes. A transfer that
    /// still runs or prepares stays off the list.
    pub(super) fn forget(&self) {
        self.list.send_if_modified(|files| {
            self.epoch.fetch_add(1, Ordering::Relaxed);
            files.clear();
            false
        });
    }
}

/// One running transfer. Dropped before [`end`](Self::end), it is listed as failed: its caller went
/// away, or the node went down.
pub(crate) struct OutgoingTransfer {
    files: OutgoingFiles,
    id: String,
    /// The bytes pulled toward the peer, for the count of a transfer that is dropped.
    pulled: Arc<AtomicU64>,
    ended: bool,
}

impl OutgoingTransfer {
    fn update(&self, change: impl FnOnce(&mut OutgoingFileView)) {
        self.files.list.send_if_modified(|files| {
            let file = files.iter_mut().rev().find(|f| f.id == self.id);
            file.map(change).is_some()
        });
    }

    /// The counter to add every pulled byte to.
    pub(crate) fn pulled(&self) -> Arc<AtomicU64> {
        self.pulled.clone()
    }

    /// `sent` bytes have been pulled toward the peer so far.
    pub(crate) fn progress(&self, sent: u64) {
        self.update(|f| f.sent = i64::try_from(sent).unwrap_or(i64::MAX));
    }

    /// The transfer is over, after `sent` bytes.
    pub(crate) fn end(mut self, sent: u64, succeeded: bool) {
        self.ended = true;
        self.update(|f| {
            f.sent = i64::try_from(sent).unwrap_or(i64::MAX);
            f.finished = true;
            f.succeeded = succeeded;
        });
    }
}

impl Drop for OutgoingTransfer {
    fn drop(&mut self) {
        if !self.ended {
            let pulled = i64::try_from(self.pulled.load(Ordering::Relaxed)).unwrap_or(i64::MAX);
            self.update(|f| {
                f.sent = f.sent.max(pulled);
                f.finished = true;
            });
        }
    }
}

fn now_rfc3339() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(now.as_secs())
        .ok()
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, now.subsec_nanos()))
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_is_listed_from_start_to_end() {
        let files = OutgoingFiles::default();
        let mut rx = files.subscribe();
        let sending = files.start("nPeer", "a.txt", 10).unwrap();
        assert!(rx.has_changed().unwrap());
        let listed = rx.borrow_and_update().clone();
        let [file] = &listed[..] else {
            panic!("{listed:?}")
        };
        assert_eq!((file.id.len(), file.peer_id.as_str()), (30, "nPeer"));
        assert_eq!((file.name.as_str(), file.declared_size), ("a.txt", 10));
        assert!(!file.finished && file.sent == 0);
        let started = chrono::DateTime::parse_from_rfc3339(&file.started).unwrap();
        assert!(started.timestamp() > 1_700_000_000, "{started}");

        sending.progress(4);
        assert!(rx.has_changed().unwrap());
        assert_eq!(rx.borrow_and_update()[0].sent, 4);
        sending.end(10, true);
        assert!(rx.has_changed().unwrap());
        let file = rx.borrow_and_update()[0].clone();
        assert_eq!((file.sent, file.finished, file.succeeded), (10, true, true));
    }

    #[test]
    fn a_dropped_transfer_is_listed_as_failed() {
        let files = OutgoingFiles::default();
        let sending = files.start("nPeer", "a.txt", 10).unwrap();
        sending.progress(4);
        drop(sending);
        let file = files.subscribe().borrow()[0].clone();
        assert_eq!((file.sent, file.finished, file.succeeded), (4, true, false));
    }

    #[test]
    fn the_list_keeps_running_transfers_and_the_newest_finished_ones() {
        let files = OutgoingFiles::default();
        let running = files.start("nPeer", "running", 1).unwrap();
        for i in 0..MAX_FINISHED + 5 {
            let sending = files.start("nPeer", &format!("f{i}"), 1).unwrap();
            sending.end(1, true);
        }
        let _next = files.start("nPeer", "next", 1).unwrap();
        let listed = files.subscribe().borrow().clone();
        assert_eq!(listed.len(), MAX_FINISHED + 2);
        assert_eq!(
            (listed[0].name.as_str(), listed[1].name.as_str()),
            ("running", "f5")
        );
        drop(running);
    }

    #[test]
    fn forgetting_is_silent_and_a_running_transfer_stays_off_the_list() {
        let files = OutgoingFiles::default();
        let sending = files.start("nPeer", "a.txt", 10).unwrap();
        let rx = files.subscribe();
        files.forget();
        sending.progress(4);
        sending.end(10, true);
        assert!(!rx.has_changed().unwrap());
        assert!(rx.borrow().is_empty());
    }

    #[test]
    fn a_send_that_began_before_the_list_was_emptied_stays_off_it() {
        let files = OutgoingFiles::default();
        let (preparing, rx) = (files.current(), files.subscribe());
        files.forget();
        let sending = preparing.start("nPeer", "old.txt", 10).unwrap();
        sending.end(10, true);
        assert!(!rx.has_changed().unwrap());
        assert!(rx.borrow().is_empty());
        let _sending = files.current().start("nPeer", "new.txt", 10).unwrap();
        assert_eq!(rx.borrow().len(), 1);
    }
}
