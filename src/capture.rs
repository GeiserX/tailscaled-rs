//! The daemon's half of `tnet debug capture`: share the engine's one capture hook between captures,
//! and for `-o` take the pcap stream off the dataplane thread and send it to a LocalAPI client (Go
//! `feature/capture/capture.go:27-58`).

use std::io::{Error, ErrorKind, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Mutex, mpsc};

/// How many records may wait for the client.
const QUEUE: usize = 4096;
/// The pcap global header.
const GLOBAL_HEADER: usize = 24;
/// A pcap record header. Bytes 8 to 11 of it are the length of the data that follows.
const RECORD_HEADER: usize = 16;

/// Held while a capture changes the engine's hook, never while it runs. Without it a capture could
/// start between another's "is the hook still mine?" and its stop, and lose its hook at once. Go
/// needs no such lock, because its captures share one sink (`feature/capture/capture.go:42-56`).
static HOOK: Mutex<()> = Mutex::const_new(());

/// Run `install`, which puts a capture's writer in the engine's hook.
pub(crate) async fn install<T>(install: impl Future<Output = T>) -> T {
    let _hook = HOOK.lock().await;
    install.await
}

/// Run `stop`, which clears the engine's hook, if the hook is still this capture's. Returns whether
/// it was: `false` means that the capture had already ended.
pub(crate) async fn stop_own(
    installed: impl FnOnce() -> bool,
    stop: impl Future<Output = ()>,
) -> bool {
    let _hook = HOOK.lock().await;
    let own = installed();
    if own {
        stop.await;
    }
    own
}

/// A writer that can tell, through [`Watched::new`]'s second value, whether the engine still holds it.
pub(crate) struct Watched<W> {
    writer: W,
    _held: Arc<()>,
}

impl<W> Watched<W> {
    pub(crate) fn new(writer: W) -> (Self, impl FnOnce() -> bool) {
        let held = Arc::new(());
        let weak = Arc::downgrade(&held);
        let writer = Self {
            writer,
            _held: held,
        };
        (writer, move || weak.strong_count() > 0)
    }
}

impl<W: Write> Write for Watched<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writer.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

/// The writer the engine's capture hook writes to. It runs on the dataplane thread, so it never
/// blocks: it queues the stream in whole pieces (the global header, then one record at a time) and
/// drops a record that finds the queue full. A slow client loses packets and never sees half a
/// record. Go writes to its client in place, which would stall the engine's dataplane instead.
pub(crate) struct RecordWriter {
    queue: mpsc::Sender<Vec<u8>>,
    /// The piece being assembled: the engine writes a record field by field.
    piece: Vec<u8>,
    header_sent: bool,
    dropped: Arc<AtomicU64>,
}

/// The receiving end of a [`RecordWriter`].
pub(crate) struct Records {
    queue: mpsc::Receiver<Vec<u8>>,
    dropped: Arc<AtomicU64>,
}

pub(crate) fn channel() -> (RecordWriter, Records) {
    let (tx, rx) = mpsc::channel(QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    (
        RecordWriter {
            queue: tx,
            piece: Vec::new(),
            header_sent: false,
            dropped: dropped.clone(),
        },
        Records { queue: rx, dropped },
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
            match self.queue.try_send(piece) {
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
    /// Whether the engine still holds the [`RecordWriter`]. It lets go when another capture takes
    /// over, when any capture stops, and when the device goes away.
    pub(crate) fn installed(&self) -> bool {
        !self.queue.is_closed()
    }

    /// How many records a slow client has cost so far.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Send records to `client` until it hangs up (Go `<-ctx.Done()`) or the capture ends (Go
    /// `<-s.WaitCh()`). `from_client` carries nothing but its end of file. A client that takes no
    /// byte for `stall` is given up, or it would hold the stream and its queue for good.
    pub(crate) async fn pump(
        &mut self,
        from_client: &mut (impl AsyncRead + Unpin),
        client: &mut (impl AsyncWrite + Unpin),
        stall: Duration,
    ) -> std::io::Result<()> {
        let send = async {
            let mut batch = Vec::new();
            while self.queue.recv_many(&mut batch, 256).await > 0 {
                let bytes = batch.concat();
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    let n = tokio::time::timeout(stall, client.write(rest)).await??;
                    if n == 0 {
                        return Err(Error::from(ErrorKind::WriteZero));
                    }
                    rest = &rest[n..];
                }
                tokio::time::timeout(stall, client.flush()).await??;
                batch.clear();
            }
            Ok(())
        };
        let mut sink = tokio::io::sink();
        tokio::select! {
            result = send => result,
            _ = tokio::io::copy(from_client, &mut sink) => Ok(()),
        }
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
        assert_eq!(records.dropped(), 2);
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

    #[tokio::test]
    async fn the_stream_is_the_engines_bytes_and_ends_with_the_capture() {
        let (mut w, mut records) = channel();
        let (client, daemon) = tokio::io::duplex(1 << 16);
        let (mut from_client, mut to_client) = tokio::io::split(daemon);
        w.write_all(&HEADER).unwrap();
        let mut want = HEADER.to_vec();
        want.extend(write_record(&mut w, b"one").unwrap());
        want.extend(write_record(&mut w, b"").unwrap());
        assert!(records.installed());
        // The engine lets go of the writer: another capture took over, or the device is gone.
        drop(w);
        tokio::time::timeout(
            Duration::from_secs(5),
            records.pump(&mut from_client, &mut to_client, Duration::from_secs(5)),
        )
        .await
        .expect("the stream must end with the capture")
        .unwrap();
        assert!(!records.installed());
        drop((from_client, to_client));
        let mut got = Vec::new();
        let mut client = client;
        client.read_to_end(&mut got).await.unwrap();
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
            stop_own(|| first_records.installed(), async {
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
                *slot.lock().unwrap() = None;
            }),
            install(async { *slot.lock().unwrap() = Some(second) }),
        );
        assert!(!first_records.installed());
        assert!(second_records.installed(), "the new capture lost its hook");
    }

    #[tokio::test]
    async fn a_replaced_capture_stops_nothing() {
        let (writer, installed) = Watched::new(Vec::<u8>::new());
        drop(writer); // the engine let go: another capture took over
        let own = stop_own(installed, async { panic!("stopped another capture") }).await;
        assert!(!own, "the capture had ended before its stop");

        let (writer, installed) = Watched::new(Vec::<u8>::new());
        let mut stopped = false;
        let own = stop_own(installed, async { stopped = true }).await;
        assert!(own && stopped);
        drop(writer);
    }

    /// A client that keeps its socket open and stops reading does not hold the capture.
    #[tokio::test]
    async fn a_client_that_stops_reading_is_given_up() {
        let (mut w, mut records) = channel();
        let (_client, daemon) = tokio::io::duplex(8);
        let (mut from_client, mut to_client) = tokio::io::split(daemon);
        w.write_all(&HEADER).unwrap();
        let ended = tokio::time::timeout(
            Duration::from_secs(5),
            records.pump(&mut from_client, &mut to_client, Duration::from_millis(50)),
        )
        .await
        .expect("a stalled client must end the stream");
        assert_eq!(ended.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(records.installed(), "the caller still has a tap to remove");
    }

    #[tokio::test]
    async fn a_client_that_hangs_up_ends_a_quiet_capture() {
        let (w, mut records) = channel();
        let (client, daemon) = tokio::io::duplex(64);
        let (mut from_client, mut to_client) = tokio::io::split(daemon);
        drop(client);
        tokio::time::timeout(
            Duration::from_secs(5),
            records.pump(&mut from_client, &mut to_client, Duration::from_secs(5)),
        )
        .await
        .expect("a hung-up client must end the stream")
        .unwrap();
        assert!(records.installed(), "the caller still has a tap to remove");
        drop(w);
    }
}
