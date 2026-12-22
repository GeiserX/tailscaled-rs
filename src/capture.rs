//! The daemon's half of `tnet debug capture`: share the engine's one capture hook between captures,
//! take the pcap stream off the dataplane thread, and send it to a LocalAPI client (Go
//! `feature/capture/capture.go:27-58`) or to a file.

use std::io::{Error, ErrorKind, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Mutex, mpsc, oneshot};

/// How many records may wait for the client or the file.
const QUEUE: usize = 4096;
/// How many bytes may wait. Normal packets reach the record limit first; this is for large ones.
const QUEUE_BYTES: usize = 16 << 20;
/// The pcap global header.
const GLOBAL_HEADER: usize = 24;
/// A pcap record header. Bytes 8 to 11 of it are the length of the data that follows.
const RECORD_HEADER: usize = 16;

/// Held while a capture changes the engine's hook, never while it runs. Without it a capture could
/// start between another's "is the hook still mine?" and its stop, and lose its hook at once. Go
/// needs no such lock, because its captures share one sink (`feature/capture/capture.go:42-56`).
static HOOK: Mutex<()> = Mutex::const_new(());

/// Run `install`, which puts a capture's writer in the engine's hook.
async fn install<T>(install: impl Future<Output = T>) -> T {
    let _hook = HOOK.lock().await;
    install.await
}

/// Run `stop`, which clears the engine's hook, if the hook is still this capture's. Returns whether
/// it was: `false` means that the capture had already ended.
async fn stop_own(held: &Weak<()>, stop: impl Future<Output = ()>) -> bool {
    let _hook = HOOK.lock().await;
    let own = held.strong_count() > 0;
    if own {
        stop.await;
    }
    own
}

/// The writer the engine's capture hook writes to. It runs on the dataplane thread, so it never
/// blocks: it queues the stream in whole pieces (the global header, then one record at a time) and
/// drops a record that finds the queue full. A slow client loses packets and never sees half a
/// record. Go writes to its client in place, which would stall the engine's dataplane instead.
pub(crate) struct RecordWriter {
    /// First, because fields drop in order: whoever sees the queue close also sees that the engine
    /// let go.
    _held: Arc<()>,
    queue: mpsc::Sender<Vec<u8>>,
    /// The piece being assembled: the engine writes a record field by field.
    piece: Vec<u8>,
    header_sent: bool,
    queued: Arc<AtomicUsize>,
    dropped: Arc<AtomicU64>,
}

/// The receiving end of a [`RecordWriter`].
pub(crate) struct Records {
    queue: mpsc::Receiver<Vec<u8>>,
    /// How many bytes of the queue are not written yet.
    queued: Arc<AtomicUsize>,
    dropped: Arc<AtomicU64>,
    /// Alive while the engine holds the [`RecordWriter`]. It lets go when another capture takes
    /// over, when this one stops, and when the device goes away.
    held: Weak<()>,
}

/// How a capture ended.
pub(crate) struct Ended<T> {
    /// What `until` gave, if that ended the capture.
    pub(crate) until: Option<T>,
    /// The engine let go of the capture before it was stopped.
    pub(crate) let_go: bool,
    /// Whether every record that was not dropped reached the output.
    pub(crate) sent: std::io::Result<()>,
    /// How many records a slow output has cost.
    pub(crate) dropped: u64,
}

/// A running capture. It does not keep the device alive, so a teardown can shut the engine down
/// while it runs, which ends it.
pub(crate) struct Tap {
    records: Records,
    dev: Weak<tailscale::Device>,
}

impl Tap {
    /// Whether the engine still holds this capture.
    #[cfg(test)]
    pub(crate) fn runs(&self) -> bool {
        self.records.held.strong_count() > 0
    }

    /// Start a capture on `dev`, and end the one that runs. The device handle is given back.
    pub(crate) async fn start(dev: Arc<tailscale::Device>) -> Result<Self, tailscale::Error> {
        let (writer, records) = channel();
        install(dev.capture_pcap(writer)).await?;
        let dev = Arc::downgrade(&dev);
        Ok(Self { records, dev })
    }

    /// [`Records::run`], then remove this capture from the device.
    pub(crate) async fn run<T>(
        self,
        out: &mut (impl AsyncWrite + Unpin),
        stall: Duration,
        until: impl Future<Output = T>,
    ) -> Ended<T> {
        let Self { records, dev } = self;
        let stop = async {
            if let Some(dev) = dev.upgrade()
                && let Err(e) = dev.stop_capture().await
            {
                tracing::warn!(error = ?e, "debug capture: stop_capture failed");
            }
        };
        records.run(out, stall, until, stop).await
    }
}

fn channel() -> (RecordWriter, Records) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicU64::new(0));
    let held = Arc::new(());
    let weak = Arc::downgrade(&held);
    (
        RecordWriter {
            queue: tx,
            piece: Vec::new(),
            header_sent: false,
            queued: queued.clone(),
            dropped: dropped.clone(),
            _held: held,
        },
        Records {
            queue: rx,
            queued,
            dropped,
            held: weak,
        },
    )
}

impl RecordWriter {
    /// The full length of the piece being assembled, once enough of it is here to tell.
    fn piece_len(&self) -> Option<usize> {
        if !self.header_sent {
            return Some(GLOBAL_HEADER);
        }
        let len = self.piece.get(8..12)?.try_into().ok()?;
        Some(RECORD_HEADER + u32::from_le_bytes(len) as usize)
    }
}

impl Write for RecordWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.piece.extend_from_slice(buf);
        while let Some(len) = self.piece_len().filter(|len| self.piece.len() >= *len) {
            let rest = self.piece.split_off(len);
            let piece = std::mem::replace(&mut self.piece, rest);
            self.header_sent = true;
            if self.queued.load(Ordering::Relaxed) + len > QUEUE_BYTES {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // Counted first, so the other side never takes off what is not counted yet.
            self.queued.fetch_add(len, Ordering::Relaxed);
            let sent = self.queue.try_send(piece);
            if sent.is_err() {
                self.queued.fetch_sub(len, Ordering::Relaxed);
            }
            match sent {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(Error::from(ErrorKind::BrokenPipe));
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Records {
    /// Write records to `out` until `until` is done (for a client, Go's `<-ctx.Done()`) or the engine
    /// lets go of the capture (Go `<-s.WaitCh()`). Then run `stop`, which clears the engine's hook,
    /// if the hook is still this capture's, and write what was queued, however long that takes. An
    /// output that takes no byte for `stall` is given up, or it would hold the capture and its queue
    /// for good.
    async fn run<T>(
        mut self,
        out: &mut (impl AsyncWrite + Unpin),
        stall: Duration,
        until: impl Future<Output = T>,
        stop: impl Future<Output = ()>,
    ) -> Ended<T> {
        let (stopping, stopped) = oneshot::channel();
        let send = send(&mut self.queue, &self.queued, out, stall, stopped);
        let mut send = std::pin::pin!(send);
        let (until, sent) = tokio::select! {
            biased;
            why = until => (Some(why), None),
            sent = &mut send => (None, Some(sent)),
        };
        let let_go = !stop_own(&self.held, stop).await;
        let sent = match sent {
            Some(sent) => sent,
            None => {
                drop(stopping);
                send.await
            }
        };
        Ended {
            until,
            let_go,
            sent,
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// Write the queued records to `out` until the writer is gone and the queue is empty. The queue takes
/// nothing more once the other end of `stopped` is dropped, so what is left has an end even if the
/// engine keeps the writer.
async fn send(
    queue: &mut mpsc::Receiver<Vec<u8>>,
    queued: &AtomicUsize,
    out: &mut (impl AsyncWrite + Unpin),
    stall: Duration,
    mut stopped: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    let mut batch = Vec::new();
    let mut closed = false;
    loop {
        let received = tokio::select! {
            biased;
            _ = &mut stopped, if !closed => {
                queue.close();
                closed = true;
                continue;
            }
            received = queue.recv_many(&mut batch, 256) => received,
        };
        if received == 0 {
            return Ok(());
        }
        let bytes = batch.concat();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let n = tokio::time::timeout(stall, out.write(rest)).await??;
            if n == 0 {
                return Err(Error::from(ErrorKind::WriteZero));
            }
            rest = &rest[n..];
        }
        tokio::time::timeout(stall, out.flush()).await??;
        batch.clear();
        queued.fetch_sub(bytes.len(), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    const HEADER: [u8; GLOBAL_HEADER] = [7; GLOBAL_HEADER];

    /// One record, written field by field as the engine's `PcapSink` does.
    fn write_record(w: &mut RecordWriter, data: &[u8]) -> std::io::Result<Vec<u8>> {
        let len = (data.len() as u32).to_le_bytes();
        let fields: [&[u8]; 5] = [&[1, 0, 0, 0], &[2, 0, 0, 0], &len, &len, data];
        for field in fields {
            w.write_all(field)?;
        }
        Ok(fields.concat())
    }

    #[test]
    fn a_full_queue_drops_whole_records() {
        let (mut w, mut records) = channel();
        w.write_all(&HEADER).unwrap();
        let record = write_record(&mut w, b"packet").unwrap();
        for _ in 0..QUEUE {
            write_record(&mut w, b"packet").unwrap();
        }
        assert_eq!(records.dropped.load(Ordering::Relaxed), 2);
        assert_eq!(records.queue.try_recv().unwrap(), HEADER);
        // The record after the dropped ones is whole.
        let last = write_record(&mut w, b"last").unwrap();
        for _ in 1..QUEUE {
            assert_eq!(records.queue.try_recv().unwrap(), record);
        }
        assert_eq!(records.queue.try_recv().unwrap(), last);
        assert!(records.queue.try_recv().is_err());
    }

    #[test]
    fn a_gone_client_is_an_error() {
        let (mut w, records) = channel();
        drop(records);
        assert_eq!(
            w.write_all(&HEADER).unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }

    /// Longer than any test here may take.
    const LONG: Duration = Duration::from_secs(60);

    #[tokio::test]
    async fn the_stream_is_the_engines_bytes_and_ends_with_the_capture() {
        let (mut w, records) = channel();
        w.write_all(&HEADER).unwrap();
        let mut want = HEADER.to_vec();
        want.extend(write_record(&mut w, b"one").unwrap());
        want.extend(write_record(&mut w, b"").unwrap());
        // The engine lets go of the writer: another capture took over, or the device is gone.
        drop(w);
        let mut got = Vec::new();
        let ended = records
            .run(&mut got, LONG, std::future::pending::<()>(), async {
                panic!("stopped another capture")
            })
            .await;
        assert!(ended.until.is_none() && ended.let_go);
        ended.sent.unwrap();
        assert_eq!(got, want);
    }

    /// The end of the window is not the end of the queue: what was captured is still written.
    #[tokio::test]
    async fn a_stopped_capture_writes_what_was_queued() {
        let (mut w, records) = channel();
        w.write_all(&HEADER).unwrap();
        let mut want = HEADER.to_vec();
        want.extend(write_record(&mut w, b"last").unwrap());
        let mut got = Vec::new();
        let ended = records
            .run(&mut got, LONG, async { "time" }, async { drop(w) })
            .await;
        assert_eq!(ended.until, Some("time"));
        assert!(!ended.let_go);
        ended.sent.unwrap();
        assert_eq!(got, want);
    }

    /// The engine's one hook, as a slot: installing replaces the writer, stopping drops it.
    type Slot = std::sync::Mutex<Option<RecordWriter>>;

    /// A capture that starts while another is between its check and its stop keeps its hook. The
    /// first one yields right there, so on this single thread the second always gets its chance.
    #[tokio::test]
    async fn a_capture_that_leaves_does_not_stop_the_one_that_starts() {
        let slot = Slot::default();
        let (first, first_records) = channel();
        let (second, second_records) = channel();
        install(async { *slot.lock().unwrap() = Some(first) }).await;

        tokio::join!(
            stop_own(&first_records.held, async {
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
                *slot.lock().unwrap() = None;
            }),
            install(async { *slot.lock().unwrap() = Some(second) }),
        );
        assert_eq!(first_records.held.strong_count(), 0);
        assert_eq!(
            second_records.held.strong_count(),
            1,
            "the new capture lost its hook"
        );
    }

    /// A slow output that keeps moving gets the whole queue, long after one `stall`.
    #[tokio::test(start_paused = true)]
    async fn a_slow_output_gets_all_that_was_queued() {
        let (mut w, records) = channel();
        w.write_all(&HEADER).unwrap();
        let mut want = HEADER.to_vec();
        want.extend(write_record(&mut w, b"last").unwrap());
        let (mut slow, mut out) = tokio::io::duplex(8);
        let reader = tokio::spawn(async move {
            let (mut got, mut some) = (Vec::new(), [0; 8]);
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                match slow.read(&mut some).await.unwrap() {
                    0 => return got,
                    n => got.extend_from_slice(&some[..n]),
                }
            }
        });
        let stall = Duration::from_secs(15);
        let ended = records
            .run(&mut out, stall, async { "time" }, async { drop(w) })
            .await;
        ended.sent.unwrap();
        drop(out);
        assert_eq!(reader.await.unwrap(), want);
    }

    /// An engine that does not let go of the writer cannot keep a stopped capture going.
    #[tokio::test]
    async fn a_stopped_queue_ends_while_the_writer_lives() {
        let (mut w, mut records) = channel();
        w.write_all(&HEADER).unwrap();
        let (stopping, stopped) = oneshot::channel();
        drop(stopping);
        let mut got = Vec::new();
        let sent = send(&mut records.queue, &records.queued, &mut got, LONG, stopped);
        tokio::time::timeout(Duration::from_secs(5), sent)
            .await
            .expect("what was queued has an end")
            .unwrap();
        assert_eq!(got, HEADER);
        assert!(w.write_all(&[0; RECORD_HEADER]).is_err());
    }

    #[tokio::test]
    async fn large_packets_reach_the_byte_limit_first() {
        let (mut w, mut records) = channel();
        w.write_all(&HEADER).unwrap();
        let packet = vec![1; 1 << 16];
        let fits = (QUEUE_BYTES - GLOBAL_HEADER) / (RECORD_HEADER + packet.len());
        assert!(fits < QUEUE);
        for _ in 0..fits + 3 {
            write_record(&mut w, &packet).unwrap();
        }
        assert_eq!(records.dropped.load(Ordering::Relaxed), 3);
        assert_eq!(records.queue.len(), 1 + fits, "whole packets are dropped");
        // What was written makes room again.
        drop(w);
        let (_stopping, stopped) = oneshot::channel();
        let mut out = tokio::io::sink();
        send(&mut records.queue, &records.queued, &mut out, LONG, stopped)
            .await
            .unwrap();
        assert_eq!(records.queued.load(Ordering::Relaxed), 0);
    }

    /// A client that keeps its socket open and stops reading does not hold the capture.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_reading_is_given_up() {
        let (mut w, records) = channel();
        let (_client, mut daemon) = tokio::io::duplex(8);
        w.write_all(&HEADER).unwrap();
        let ended = records
            .run(&mut daemon, LONG, std::future::pending::<()>(), async {
                drop(w)
            })
            .await;
        assert_eq!(ended.sent.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(!ended.let_go, "the tap had to be removed");
    }
}
