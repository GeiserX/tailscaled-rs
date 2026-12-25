//! The accept loop that the optional TCP listeners share: the SOCKS5 proxy, the HTTP proxy and the
//! debug server.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

/// The wait after a failed accept. It doubles with each failure in a row, up to the longest, as in Go's
/// `net/http` (`Server.Serve`).
const FIRST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// Where the loop gets its connections: a listener, or a script in the tests.
trait Accept {
    type Stream;
    async fn accept(&self) -> std::io::Result<(Self::Stream, SocketAddr)>;
}

impl Accept for TcpListener {
    type Stream = TcpStream;
    async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        TcpListener::accept(self).await
    }
}

/// Bind the `what` listener on `listen_addr`, and say where it listens (the port can be 0).
pub(crate) async fn bind(what: &str, listen_addr: &str) -> Result<(TcpListener, String)> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("binding {what} listener {listen_addr}"))?;
    let bound = listener
        .local_addr()
        .map(|a: SocketAddr| a.to_string())
        .unwrap_or_else(|_| listen_addr.to_string());
    Ok((listener, bound))
}

/// Serve each connection on its own task until `shutdown` resolves, then end the open ones. At most
/// `max_connections` are served at a time and one more is closed at once. A connection that fails is
/// logged under `name` and never ends the loop. A failed accept is tried again after a short wait.
pub(crate) async fn serve<H, F>(
    listener: TcpListener,
    name: &'static str,
    max_connections: usize,
    shutdown: impl Future<Output = ()>,
    handle: H,
) where
    H: Fn(TcpStream) -> F,
    F: Future<Output = Result<()>> + Send + 'static,
{
    let mut conns = tokio::task::JoinSet::new();
    accept_until(
        &listener,
        name,
        max_connections,
        shutdown,
        handle,
        &mut conns,
    )
    .await;
    // Drop in-flight handlers on shutdown (they own only their streams).
    conns.shutdown().await;
}

/// The loop of [`serve`], over any source of connections. It leaves the open ones in `conns`.
async fn accept_until<A, H, F>(
    listener: &A,
    name: &'static str,
    max_connections: usize,
    shutdown: impl Future<Output = ()>,
    handle: H,
    conns: &mut tokio::task::JoinSet<()>,
) where
    A: Accept,
    H: Fn(A::Stream) -> F,
    F: Future<Output = Result<()>> + Send + 'static,
{
    // A connection holds its permit until it ends.
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let mut pause = Duration::ZERO;
    // A point in time, because a connection that ends starts the `select!` anew.
    let mut not_before = Instant::now();

    tokio::pin!(shutdown);
    loop {
        let next = async {
            if !pause.is_zero() {
                tokio::time::sleep_until(not_before).await;
            }
            listener.accept().await
        };
        tokio::select! {
            _ = &mut shutdown => break,
            // Clean up the finished connections while the listener runs.
            Some(_) = conns.join_next() => {}
            accepted = next => {
                match accepted {
                    Ok((stream, peer)) => {
                        pause = Duration::ZERO;
                        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                            tracing::warn!("{name}: connection cap reached; dropping connection");
                            continue;
                        };
                        let handled = handle(stream);
                        conns.spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handled.await {
                                // A client that hangs up early is routine; log at debug.
                                tracing::debug!(error = %e, %peer, "{name}: connection ended");
                            }
                        });
                    }
                    // This client went away before its turn. Go takes the next one at once too.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {}
                    Err(e) => {
                        pause = (pause * 2).clamp(FIRST_PAUSE, LONGEST_PAUSE);
                        not_before = Instant::now() + pause;
                        tracing::warn!(error = %e, "{name}: accept failed; retrying in {pause:?}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Whether the server closed `conn`. A reset counts: it depends on what was still unread.
    async fn closed(conn: &mut TcpStream) -> bool {
        let mut byte = [0u8; 1];
        let read = conn.read(&mut byte);
        let read = tokio::time::timeout(std::time::Duration::from_secs(10), read).await;
        !matches!(read.expect("the server must act"), Ok(1..))
    }

    #[tokio::test]
    async fn the_cap_closes_one_more_connection_and_shutdown_ends_the_open_ones() {
        let (listener, addr) = bind("test", "127.0.0.1:0").await.unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        // Echo one byte at a time. A 0 ends the connection with an error.
        let server = tokio::spawn(serve(
            listener,
            "test",
            2,
            async { drop(stopped.await) },
            |mut stream| async move {
                loop {
                    match stream.read_u8().await? {
                        0 => anyhow::bail!("asked to fail"),
                        b => stream.write_u8(b).await?,
                    }
                }
            },
        ));
        async fn open(addr: &str) -> TcpStream {
            let mut conn = TcpStream::connect(addr).await.unwrap();
            let _ = conn.write_u8(7).await;
            conn
        }
        let mut first = open(&addr).await;
        assert_eq!(first.read_u8().await.unwrap(), 7);
        let mut second = open(&addr).await;
        assert_eq!(second.read_u8().await.unwrap(), 7);
        assert!(closed(&mut open(&addr).await).await, "one over the cap");

        // A connection that failed gives its place back, and the loop goes on.
        first.write_u8(0).await.unwrap();
        assert!(closed(&mut first).await);
        let mut third = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let mut conn = open(&addr).await;
                if !closed(&mut conn).await {
                    break conn;
                }
            }
        })
        .await
        .expect("the place must be free again");

        stop.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("the loop must end while connections are open")
            .unwrap();
        assert!(closed(&mut second).await && closed(&mut third).await);
        assert!(TcpStream::connect(&addr).await.is_err());
    }

    /// What [`accept_until`] asks for in turn: an error, a connection that ends after a time, or
    /// (at the end) nothing more. It notes when it was asked.
    struct Script {
        steps: std::cell::RefCell<std::vec::IntoIter<std::result::Result<Duration, ErrorKind>>>,
        asked: std::cell::RefCell<Vec<u128>>,
        start: Instant,
    }

    impl Script {
        fn new(steps: Vec<std::result::Result<Duration, ErrorKind>>) -> Self {
            Self {
                steps: std::cell::RefCell::new(steps.into_iter()),
                asked: Default::default(),
                start: Instant::now(),
            }
        }

        /// Run the loop for `time` and return how many connections it still holds.
        async fn run(&self, time: Duration) -> usize {
            let mut conns = tokio::task::JoinSet::new();
            let stop = tokio::time::sleep(time);
            let handle = |lasts| async move {
                tokio::time::sleep(lasts).await;
                Ok(())
            };
            accept_until(self, "test", 100, stop, handle, &mut conns).await;
            assert_eq!(self.start.elapsed(), time, "the end must not wait");
            conns.len()
        }
    }

    impl Accept for Script {
        type Stream = Duration;
        async fn accept(&self) -> std::io::Result<(Duration, SocketAddr)> {
            let step = self.steps.borrow_mut().next();
            let Some(step) = step else {
                return std::future::pending().await;
            };
            let at = self.start.elapsed().as_millis();
            self.asked.borrow_mut().push(at);
            step.map(|lasts| (lasts, ([127, 0, 0, 1], 1).into()))
                .map_err(std::io::Error::from)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_accept_waits_longer_each_time_until_one_works() {
        let mut steps = vec![Err(ErrorKind::Other); 10];
        steps.push(Ok(Duration::ZERO));
        steps.extend([Err(ErrorKind::Other); 2]);
        let script = Script::new(steps);
        script.run(Duration::from_secs(60)).await;
        let asked = script.asked.take();
        let waits: Vec<_> = asked.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 0, 5]);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_does_not_wait_for_the_next_try() {
        // 5 + 10 + .. + 640 ms are over at 1275 ms, and the next try is a second later.
        let script = Script::new(vec![Err(ErrorKind::Other); 100]);
        script.run(Duration::from_millis(1300)).await;
        assert_eq!(script.asked.take().len(), 9);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_ends_does_not_move_the_next_try() {
        // They end every 3 ms, while the loop waits 5, 10 and 20 ms.
        let mut steps: Vec<_> = (1..20).map(|i| Ok(Duration::from_millis(3 * i))).collect();
        steps.extend([Err(ErrorKind::Other); 4]);
        let script = Script::new(steps);
        assert_eq!(script.run(Duration::from_secs(1)).await, 0);
        assert_eq!(script.asked.take()[19..], [0, 5, 15, 35]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_went_away_early_costs_no_wait() {
        let script = Script::new(vec![Err(ErrorKind::ConnectionAborted); 50]);
        script.run(Duration::from_secs(1)).await;
        assert_eq!(script.asked.take(), [0; 50]);
    }

    #[tokio::test(start_paused = true)]
    async fn finished_connections_are_not_kept() {
        let mut steps = vec![Ok(Duration::from_millis(1)); 50];
        steps.push(Ok(Duration::MAX / 4));
        let script = Script::new(steps);
        let open = script.run(Duration::from_secs(1)).await;
        assert_eq!(open, 1, "only the connection that is still open");
    }

    #[tokio::test]
    async fn a_failed_bind_names_the_listener_and_the_address() {
        let (_held, addr) = bind("first", "127.0.0.1:0").await.unwrap();
        let err = bind("SOCKS5", &addr).await.unwrap_err();
        assert_eq!(err.to_string(), format!("binding SOCKS5 listener {addr}"));
    }
}
