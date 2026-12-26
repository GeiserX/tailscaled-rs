//! A systemd whose notify queue is full, and a client that asks the LocalAPI in the meantime.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

pub(crate) struct FullQueue {
    systemd: UnixDatagram,
    waiting: usize,
    _senders: Vec<UnixDatagram>,
}

impl FullQueue {
    pub(crate) fn new(path: &Path) -> Self {
        let systemd = UnixDatagram::bind(path).unwrap();
        let mut waiting = 0;
        let mut senders = Vec::new();
        loop {
            // The buffer of one sender can be too small to fill the queue. It is full when a new sender
            // cannot send its first message, as `tailnetd` is one.
            let sender = UnixDatagram::unbound().unwrap();
            sender.set_nonblocking(true).unwrap();
            let mut sent = 0;
            let full = loop {
                match sender.send_to(b"STATUS=\n", path) {
                    Ok(_) => sent += 1,
                    Err(e) => break e,
                }
            };
            assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock);
            if sent == 0 {
                break;
            }
            waiting += sent;
            senders.push(sender);
        }
        Self {
            systemd,
            waiting,
            _senders: senders,
        }
    }

    /// systemd reads again. The message that waited comes after the others.
    pub(crate) fn read_until_ready(&self) {
        for _ in 0..self.waiting {
            self.systemd.recv(&mut [0u8; 64]).unwrap();
        }
        assert_ready(&self.systemd);
    }
}

pub(crate) fn assert_ready(systemd: &UnixDatagram) {
    systemd
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut message = [0u8; 64];
    let n = systemd.recv(&mut message).expect("a message from tailnetd");
    assert_eq!(&message[..n], b"READY=1\n");
}

/// Connect as soon as the socket is open, and say whether the LocalAPI answers within `wait`.
pub(crate) fn localapi_answers(localapi: &Path, wait: Duration) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut client = loop {
        match UnixStream::connect(localapi) {
            Ok(client) => break client,
            Err(e) => assert!(
                Instant::now() < deadline,
                "tailnetd reports that it is up, and its socket is not open: {e}"
            ),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    client.set_read_timeout(Some(wait)).unwrap();
    client.write_all(b"{\"cmd\":\"version\"}\n").unwrap();
    let mut answer = String::new();
    match BufReader::new(client).read_line(&mut answer) {
        Ok(_) => {
            assert!(answer.contains(env!("CARGO_PKG_VERSION")), "{answer:?}");
            true
        }
        Err(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
            false
        }
    }
}
