//! The accept loop that the optional TCP listeners share: the SOCKS5 proxy, the HTTP proxy and the
//! debug server.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};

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
/// logged under `name` and never ends the loop.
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
    // A connection holds its permit until it ends.
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let mut conns: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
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
                    Err(e) => tracing::warn!(error = %e, "{name}: accept failed"),
                }
            }
        }
    }
    // Drop in-flight handlers on shutdown (they own only their streams).
    conns.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[tokio::test]
    async fn a_failed_bind_names_the_listener_and_the_address() {
        let (_held, addr) = bind("first", "127.0.0.1:0").await.unwrap();
        let err = bind("SOCKS5", &addr).await.unwrap_err();
        assert_eq!(err.to_string(), format!("binding SOCKS5 listener {addr}"));
    }
}
